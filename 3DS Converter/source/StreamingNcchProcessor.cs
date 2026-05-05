using System.Security.Cryptography;
using System.Text;

namespace Tds2Cia
{
	// Result of stream-processing one NCCH partition. The partition bytes themselves
	// are NOT held in memory -- the only thing carried out is the small metadata
	// extracted from ExHeader/ExeFs plus the SHA-256 over the produced output stream.
	internal sealed class StreamingNcchInfo
	{
		public required bool IsCfa { get; init; }
		public byte []? DependencyList { get; init; }
		public byte []? CoreVersion { get; init; }
		public ulong SaveDataSize { get; init; }
		public byte []? IconBytes { get; init; }
		public required byte [] ContentSha256 { get; init; }
	}

	// Stream-based NCCH decrypt + transform + hash + write pipeline. Memory usage is
	// O(chunk_size + small_headers) regardless of partition size, so 3.x GB partitions
	// (e.g. Monster Hunter 4 Ultimate, 4 GB cart) work without blowing past the .NET
	// `Array.MaxLength` ~2 GB ceiling that bites a `new byte[partition_size]` approach.
	//
	// Pipeline:
	//   1. Read NCCH header (0x200 B), ExHeader+AcexDesc (<=0x800 B), ExeFs header (0x200 B)
	//      into RAM. Decrypt + patch them (set NoCrypto / useOnSd, recompute exhdrHash).
	//   2. Build a sorted region plan: Buffer (cached, modified), Verbatim (copy),
	//      AesCtr (chunked decrypt), ZeroFill.
	//   3. Walk plan in offset order, gap-filling with Verbatim from the input stream,
	//      writing to output and updating the running SHA-256.
	internal static class StreamingNcchProcessor
	{
		private const int NcchHeaderSize = 0x200;
		private const int ExeFsHeaderSize = 0x200;
		private const int ExeFsFileEntryCount = 10;
		private const int CtrRegionExHdr = 1;
		private const int CtrRegionExeFs = 2;
		private const int CtrRegionRomFs = 3;
		private const byte OtherFixedCrypto = 0x01;
		private const byte OtherNoCrypto = 0x04;
		private const byte OtherSeedCrypto = 0x20;
		// 4 MiB chunk for AES-CTR streaming: aligned to 16-byte AES block boundary,
		// big enough to amortize syscall + mode-switch overhead, small enough that
		// a 4 GB partition runs in ~constant RAM.
		private const int ChunkSize = 4 << 20;

		public static StreamingNcchInfo Process (
			Stream input ,
			long inputOffset ,
			long partitionSize ,
			Stream output ,
			SeedDb? seedDb ,
			bool verbose ,
			Action<string>? log = null )
		{
			if ( partitionSize < NcchHeaderSize )
				throw new InvalidDataException ( "Partition smaller than NCCH header." );

			// ---- 1. Read NCCH header into RAM ----
			input.Position = inputOffset;
			var ncchHdr = new byte [ NcchHeaderSize ];
			input.ReadExactly ( ncchHdr , 0 , NcchHeaderSize );
			if ( !( ncchHdr [ 0x100 ] == 'N' && ncchHdr [ 0x101 ] == 'C' && ncchHdr [ 0x102 ] == 'C' && ncchHdr [ 0x103 ] == 'H' ) )
				throw new InvalidDataException ( "Partition does not start with NCCH magic." );

			ulong titleId = BinaryUtils.ReadU64Le ( ncchHdr.AsSpan ( 0x108 , 8 ) );
			ulong programId = BinaryUtils.ReadU64Le ( ncchHdr.AsSpan ( 0x118 , 8 ) );
			uint exhdrSize = BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x180 , 4 ) );
			bool isCfa = ( ncchHdr [ 0x18D ] & 0x03 ) == 0x01;
			byte cryptoMethod = ncchHdr [ 0x18B ];
			byte blockFlag = ncchHdr [ 0x18E ];
			byte otherFlag = ncchHdr [ 0x18F ];
			int blockSize = 1 << ( blockFlag + 9 );
			bool alreadyDecrypted = ( otherFlag & OtherNoCrypto ) != 0;

			if ( ( otherFlag & OtherFixedCrypto ) != 0 )
				throw new NotSupportedException ( "NCCH uses FixedCryptoKey (system app); not supported." );
			bool usesSeedCrypto = ( otherFlag & OtherSeedCrypto ) != 0;
			if ( usesSeedCrypto && seedDb is null )
				throw new InvalidDataException (
					"NCCH uses SeedCrypto but no seeddb.bin was provided. Pass --seeddb <path> " +
					"to point at the dump from your console (SD: Nintendo 3DS/{ID0}/{ID1}/dbs/seeddb.bin)." );

			long plainOff = ( long ) BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x190 , 4 ) ) * blockSize;
			long plainSize = ( long ) BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x194 , 4 ) ) * blockSize;
			long logoOff = ( long ) BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x198 , 4 ) ) * blockSize;
			long logoSize = ( long ) BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x19C , 4 ) ) * blockSize;
			long exefsOff = ( long ) BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x1A0 , 4 ) ) * blockSize;
			long exefsSize = ( long ) BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x1A4 , 4 ) ) * blockSize;
			long romfsOff = ( long ) BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x1B0 , 4 ) ) * blockSize;
			long romfsSize = ( long ) BinaryUtils.ReadU32Le ( ncchHdr.AsSpan ( 0x1B4 , 4 ) ) * blockSize;

			// ---- 2. Compute keys ----
			byte []? primaryKey = null;
			byte []? secondaryKey = null;
			if ( !alreadyDecrypted )
			{
				var keyY = new byte [ 16 ];
				ncchHdr.AsSpan ( 0 , 16 ).CopyTo ( keyY );
				primaryKey = KeyScrambler.Derive ( NcchKeys.KeyX_0x2C , keyY );

				byte [] secondaryKeyY;
				if ( usesSeedCrypto )
				{
					if ( !seedDb!.TryGetSeed ( programId , out var seed ) )
						throw new InvalidDataException (
							$"NCCH uses SeedCrypto but no seed for programId 0x{programId:X16} found in {seedDb.Source}." );
					if ( !SeedDb.VerifySeed ( seed , programId , ncchHdr.AsSpan ( 0x114 , 4 ) ) )
						throw new InvalidDataException (
							$"Seed for programId 0x{programId:X16} found in seeddb but checksum mismatch." );
					secondaryKeyY = SeedDb.DeriveSeededKeyY ( keyY , seed );
					log?.Invoke ( $"  SeedCrypto: programId=0x{programId:X16}, seeded KeyY derived" );
				}
				else
				{
					secondaryKeyY = keyY;
				}
				secondaryKey = KeyScrambler.Derive ( NcchKeys.SecondaryKeyXFor ( cryptoMethod ) , secondaryKeyY );
				log?.Invoke ( $"  cryptoMethod=0x{cryptoMethod:X2}, blockSize=0x{blockSize:X}, titleId=0x{titleId:X16}" );
			}
			else
			{
				log?.Invoke ( "  NCCH already decrypted (NoCrypto bit set), skipping AES-CTR." );
			}

			// ---- 3. Read+decrypt+patch ExHeader (CXI only) ----
			byte []? exhdrFull = null;
			ulong saveDataSize = 0;
			byte []? dependencyList = null;
			byte []? coreVersion = null;
			if ( !isCfa && exhdrSize > 0 )
			{
				int totalExhdrSize = ( int ) exhdrSize + 0x400; // ExHeader + AccessDesc
				exhdrFull = new byte [ totalExhdrSize ];
				input.Position = inputOffset + NcchHeaderSize;
				input.ReadExactly ( exhdrFull , 0 , totalExhdrSize );
				if ( !alreadyDecrypted )
				{
					AesCtr.CryptInPlace ( primaryKey! , MakeCtr ( titleId , CtrRegionExHdr ) , exhdrFull , 0 , totalExhdrSize );
				}
				// Patch codeSetInfo.flag bit 1 (useOnSd) -- required for CIA installs to be
				// routed to SD storage. Cart NCCHs leave this clear.
				byte before = exhdrFull [ 0x0D ];
				exhdrFull [ 0x0D ] = ( byte ) ( before | 0x02 );
				if ( before != exhdrFull [ 0x0D ] )
					log?.Invoke ( $"  ExHeader codeSetInfo.flag patched: 0x{before:X2}->0x{exhdrFull [ 0x0D ]:X2}" );

				// Update NCCH header.exhdrHash to match the patched ExHeader.
				var newHash = SHA256.HashData ( exhdrFull.AsSpan ( 0 , ( int ) exhdrSize ) );
				newHash.CopyTo ( ncchHdr.AsSpan ( 0x160 , 0x20 ) );

				dependencyList = exhdrFull.AsSpan ( 0x40 , 0x180 ).ToArray ();
				saveDataSize = BinaryUtils.ReadU64Le ( exhdrFull.AsSpan ( 0x1C0 , 8 ) );
				coreVersion = exhdrFull.AsSpan ( 0x208 , 4 ).ToArray ();
			}

			// Patch NCCH header to mark as decrypted:
			//   * NoCrypto bit on  -> system skips all NCCH crypto (incl. SeedCrypto).
			//   * SeedCrypto bit off -> the title no longer "needs" the system seeddb
			//                          to launch. Together with NoCrypto this makes
			//                          the CIA portable across consoles that don't
			//                          have the per-title seed registered.
			//   * KeyX selector cleared (no longer meaningful with NoCrypto).
			if ( !alreadyDecrypted )
			{
				byte flag = ncchHdr [ 0x18F ];
				flag |= OtherNoCrypto;
				flag = ( byte ) ( flag & ~OtherSeedCrypto );
				ncchHdr [ 0x18F ] = flag;
				ncchHdr [ 0x18B ] = 0;
			}

			// ---- 4. Read+decrypt ExeFs header + parse file entries ----
			byte []? exefsHdrBuf = null;
			var exefsFiles = new List<ExeFsFile> ();
			byte []? iconBytes = null;
			if ( exefsSize > 0 )
			{
				exefsHdrBuf = new byte [ ExeFsHeaderSize ];
				input.Position = inputOffset + exefsOff;
				input.ReadExactly ( exefsHdrBuf , 0 , ExeFsHeaderSize );
				if ( !alreadyDecrypted )
				{
					AesCtr.CryptInPlace ( primaryKey! , MakeCtr ( titleId , CtrRegionExeFs ) , exefsHdrBuf , 0 , ExeFsHeaderSize );
				}

				for ( int i = 0 ; i < ExeFsFileEntryCount ; i++ )
				{
					int entryOff = i * 0x10;
					uint fileOff = BinaryUtils.ReadU32Le ( exefsHdrBuf.AsSpan ( entryOff + 8 , 4 ) );
					uint fileSize = BinaryUtils.ReadU32Le ( exefsHdrBuf.AsSpan ( entryOff + 12 , 4 ) );
					if ( fileSize == 0 )
						continue;
					int nameLen = exefsHdrBuf.AsSpan ( entryOff , 8 ).IndexOf ( ( byte ) 0 );
					if ( nameLen < 0 )
						nameLen = 8;
					string name = Encoding.ASCII.GetString ( exefsHdrBuf , entryOff , nameLen );
					bool primary = name == "icon" || name == "banner";
					exefsFiles.Add ( new ExeFsFile { Name = name , FileOffsetInFiles = fileOff , FileSize = fileSize , UsePrimary = primary } );
				}

				// Pre-extract icon bytes for the Meta region (small; needed by MetaBuilder).
				var icon = exefsFiles.FirstOrDefault ( f => f.Name == "icon" );
				if ( icon is not null )
				{
					iconBytes = new byte [ icon.FileSize ];
					long absOffsetInExefs = ExeFsHeaderSize + icon.FileOffsetInFiles;
					input.Position = inputOffset + exefsOff + absOffsetInExefs;
					input.ReadExactly ( iconBytes , 0 , ( int ) icon.FileSize );
					if ( !alreadyDecrypted )
					{
						var ctr = MakeCtr ( titleId , CtrRegionExeFs );
						AesCtr.AddBlockOffset ( ctr , ( ulong ) ( absOffsetInExefs / 16 ) );
						AesCtr.CryptInPlace ( icon.UsePrimary ? primaryKey! : secondaryKey! , ctr , iconBytes , 0 , iconBytes.Length );
					}
				}
			}

			// ---- 5. Build region plan ----
			var ops = new List<RegionOp> ( capacity: 8 + exefsFiles.Count * 2 );
			ops.Add ( new RegionOp { Offset = 0 , Length = NcchHeaderSize , Action = OpAction.Buffer , Buffer = ncchHdr } );
			if ( exhdrFull is not null )
			{
				ops.Add ( new RegionOp { Offset = NcchHeaderSize , Length = exhdrFull.Length , Action = OpAction.Buffer , Buffer = exhdrFull } );
			}
			// Logo/PlainRegion: plaintext on the cart, copied verbatim. We don't need to
			// emit explicit ops for them -- the gap filler between Buffer/AesCtr regions
			// already streams the bytes through verbatim. Listing them here would just
			// duplicate work and risk overlap with explicit AesCtr regions.
			if ( exefsHdrBuf is not null )
			{
				ops.Add ( new RegionOp { Offset = exefsOff , Length = ExeFsHeaderSize , Action = OpAction.Buffer , Buffer = exefsHdrBuf } );
				foreach ( var f in exefsFiles )
				{
					long absOff = exefsOff + ExeFsHeaderSize + f.FileOffsetInFiles;
					long paddedSize = BinaryUtils.Align ( ( long ) f.FileSize , 0x200 );
					if ( alreadyDecrypted )
					{
						ops.Add ( new RegionOp { Offset = absOff , Length = ( long ) f.FileSize , Action = OpAction.Verbatim } );
					}
					else
					{
						var ctr = MakeCtr ( titleId , CtrRegionExeFs );
						AesCtr.AddBlockOffset ( ctr , ( ulong ) ( ( ExeFsHeaderSize + f.FileOffsetInFiles ) / 16 ) );
						ops.Add ( new RegionOp
						{
							Offset = absOff ,
							Length = ( long ) f.FileSize ,
							Action = OpAction.AesCtr ,
							AesKey = f.UsePrimary ? primaryKey : secondaryKey ,
							AesCounter = ctr ,
						} );
					}
					if ( paddedSize > f.FileSize )
					{
						ops.Add ( new RegionOp
						{
							Offset = absOff + ( long ) f.FileSize ,
							Length = paddedSize - ( long ) f.FileSize ,
							Action = OpAction.ZeroFill ,
						} );
					}
				}
			}
			if ( romfsSize > 0 )
			{
				if ( alreadyDecrypted )
				{
					ops.Add ( new RegionOp { Offset = romfsOff , Length = romfsSize , Action = OpAction.Verbatim } );
				}
				else
				{
					ops.Add ( new RegionOp
					{
						Offset = romfsOff ,
						Length = romfsSize ,
						Action = OpAction.AesCtr ,
						AesKey = secondaryKey ,
						AesCounter = MakeCtr ( titleId , CtrRegionRomFs ) ,
					} );
				}
			}
			ops.Sort ( ( a , b ) => a.Offset.CompareTo ( b.Offset ) );

			// ---- 6. Walk plan, stream output, hash ----
			using var sha = IncrementalHash.CreateHash ( HashAlgorithmName.SHA256 );
			var chunkBuf = new byte [ ChunkSize ];
			long writePos = 0;

			void EmitBuffer ( byte [] data )
			{
				output.Write ( data , 0 , data.Length );
				sha.AppendData ( data , 0 , data.Length );
				writePos += data.Length;
			}

			void EmitFromInput ( long count , byte []? aesKey , byte []? aesCounter )
			{
				input.Position = inputOffset + writePos;
				byte []? ctr = aesKey is null ? null : ( byte [] ) aesCounter!.Clone ();
				long bytesProcessed = 0;
				while ( count > 0 )
				{
					int n = ( int ) Math.Min ( count , chunkBuf.Length );
					input.ReadExactly ( chunkBuf , 0 , n );
					if ( aesKey is not null )
					{
						var stepCtr = ( byte [] ) ctr!.Clone ();
						AesCtr.AddBlockOffset ( stepCtr , ( ulong ) ( bytesProcessed / 16 ) );
						AesCtr.CryptInPlace ( aesKey , stepCtr , chunkBuf , 0 , n );
					}
					output.Write ( chunkBuf , 0 , n );
					sha.AppendData ( chunkBuf , 0 , n );
					writePos += n;
					count -= n;
					bytesProcessed += n;
				}
			}

			void EmitZeros ( long count )
			{
				Array.Clear ( chunkBuf , 0 , ( int ) Math.Min ( count , chunkBuf.Length ) );
				while ( count > 0 )
				{
					int n = ( int ) Math.Min ( count , chunkBuf.Length );
					output.Write ( chunkBuf , 0 , n );
					sha.AppendData ( chunkBuf , 0 , n );
					writePos += n;
					count -= n;
				}
			}

			foreach ( var op in ops )
			{
				if ( writePos < op.Offset )
				{
					// Gap -> verbatim copy from input (logo, plain region, alignment padding).
					EmitFromInput ( op.Offset - writePos , null , null );
				}
				else if ( writePos > op.Offset )
				{
					throw new InvalidDataException (
						$"Overlapping NCCH regions at offset 0x{op.Offset:X} (already at 0x{writePos:X})." );
				}
				switch ( op.Action )
				{
					case OpAction.Buffer:
						EmitBuffer ( op.Buffer! );
						break;
					case OpAction.Verbatim:
						EmitFromInput ( op.Length , null , null );
						break;
					case OpAction.AesCtr:
						EmitFromInput ( op.Length , op.AesKey , op.AesCounter );
						break;
					case OpAction.ZeroFill:
						EmitZeros ( op.Length );
						break;
				}
			}
			if ( writePos < partitionSize )
			{
				// Trailing bytes after the last region: verbatim. If the input is shorter
				// than the padded partition slot (rare), zero-pad the remainder.
				long inputAvail = Math.Max ( 0 , ( input.Length - ( inputOffset + writePos ) ) );
				long trailing = partitionSize - writePos;
				long fromInput = Math.Min ( inputAvail , trailing );
				if ( fromInput > 0 )
					EmitFromInput ( fromInput , null , null );
				if ( trailing - fromInput > 0 )
					EmitZeros ( trailing - fromInput );
			}

			return new StreamingNcchInfo
			{
				IsCfa = isCfa ,
				DependencyList = dependencyList ,
				CoreVersion = coreVersion ,
				SaveDataSize = saveDataSize ,
				IconBytes = iconBytes ,
				ContentSha256 = sha.GetHashAndReset () ,
			};
		}

		private static byte [] MakeCtr ( ulong titleId , byte region )
		{
			var ctr = new byte [ 16 ];
			BinaryUtils.WriteU64Be ( ctr.AsSpan ( 0 , 8 ) , titleId );
			ctr [ 8 ] = region;
			return ctr;
		}

		private sealed class ExeFsFile
		{
			public required string Name { get; init; }
			public required uint FileOffsetInFiles { get; init; }
			public required uint FileSize { get; init; }
			public required bool UsePrimary { get; init; }
		}

		private enum OpAction { Buffer, Verbatim, AesCtr, ZeroFill }

		private sealed class RegionOp
		{
			public required long Offset { get; init; }
			public required long Length { get; init; }
			public required OpAction Action { get; init; }
			public byte []? Buffer { get; init; }
			public byte []? AesKey { get; init; }
			public byte []? AesCounter { get; init; }
		}
	}
}
