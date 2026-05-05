using System.Text;

namespace Tds2Cia
{
	// Result of decrypting an NCCH partition: the in-place mutated byte array plus
	// metadata extracted from the now-plaintext ExHeader and ExeFs (when present).
	// CFAs (e-Manual, DLP child, etc.) have no ExHeader so most fields stay null.
	internal sealed class DecryptedNcch
	{
		public required byte [] PartitionBytes { get; init; }
		public required bool IsCfa { get; init; }
		public byte []? DependencyList { get; init; } // 0x180 bytes (48 x 8-byte title IDs)
		public byte []? CoreVersion { get; init; }    // 4 bytes
		public ulong SaveDataSize { get; init; }     // from ExHeader.systemInfo (LE u64)
		public byte []? IconBytes { get; init; }      // ExeFs/icon contents, exact size (not padded)
	}

	internal static class NcchDecryptor
	{
		private const int NcchHeaderSize = 0x200;
		private const int ExeFsHeaderSize = 0x200;
		private const int ExeFsFileEntryCount = 10;

		private const int OFFSET_TITLE_ID = 0x108;
		private const int OFFSET_SEED_CHECKSUM = 0x114;
		private const int OFFSET_PROGRAM_ID = 0x118;
		private const int OFFSET_EXHDR_SZ = 0x180;
		private const int OFFSET_FLAGS = 0x188;
		private const int OFFSET_EXEFS_OFF = 0x1A0;
		private const int OFFSET_EXEFS_SZ = 0x1A4;
		private const int OFFSET_ROMFS_OFF = 0x1B0;
		private const int OFFSET_ROMFS_SZ = 0x1B4;

		private const int FLAG_KEYX = 3;
		private const int FLAG_CONTENT_TYPE = 5;
		private const int FLAG_BLOCK_SIZE = 6;
		private const int FLAG_OTHER = 7;

		private const byte OTHER_FIXED_CRYPTO = 0x01;
		private const byte OTHER_NO_CRYPTO = 0x04;
		private const byte OTHER_SEED_CRYPTO = 0x20;

		private const byte CTR_REGION_EXHDR = 1;
		private const byte CTR_REGION_EXEFS = 2;
		private const byte CTR_REGION_ROMFS = 3;

		// ExHeader SCI offsets (within the 0x400 ExHeader region):
		private const int EXHDR_DEPENDENCY_LIST_OFF = 0x040;
		private const int EXHDR_DEPENDENCY_LIST_LEN = 0x180;
		private const int EXHDR_SAVEDATA_SIZE_OFF = 0x1C0;
		private const int EXHDR_CORE_VERSION_OFF = 0x208;

		public static DecryptedNcch DecryptInPlace ( byte [] partition , bool verbose , Action<string>? log = null , SeedDb? seedDb = null )
		{
			if ( partition.Length < NcchHeaderSize )
				throw new InvalidDataException ( "NCCH partition too small." );
			if ( !( partition [ 0x100 ] == 'N' && partition [ 0x101 ] == 'C' && partition [ 0x102 ] == 'C' && partition [ 0x103 ] == 'H' ) )
				throw new InvalidDataException ( "Partition does not start with NCCH magic." );

			// (flags[5] & 3) == 1 -> CFA (CTR File Archive). Otherwise CXI.
			bool isCfa = ( partition [ OFFSET_FLAGS + FLAG_CONTENT_TYPE ] & 3 ) == 1;

			byte otherFlag = partition [ OFFSET_FLAGS + FLAG_OTHER ];
			bool alreadyDecrypted = ( otherFlag & OTHER_NO_CRYPTO ) != 0;

			if ( ( otherFlag & OTHER_FIXED_CRYPTO ) != 0 )
				throw new NotSupportedException ( "NCCH uses FixedCryptoKey (system app); not supported." );

			bool usesSeedCrypto = ( otherFlag & OTHER_SEED_CRYPTO ) != 0;
			if ( usesSeedCrypto && seedDb is null )
				throw new InvalidDataException (
					"NCCH uses SeedCrypto but no seeddb.bin was provided. Pass --seeddb <path> " +
					"to point at the dump from your console (SD: Nintendo 3DS/{ID0}/{ID1}/dbs/seeddb.bin)." );

			byte blockFlag = partition [ OFFSET_FLAGS + FLAG_BLOCK_SIZE ];
			int blockSize = 1 << ( blockFlag + 9 );

			ulong titleId = BinaryUtils.ReadU64Le ( partition.AsSpan ( OFFSET_TITLE_ID , 8 ) );

			byte []? primaryKey = null;
			byte []? secondaryKey = null;
			if ( !alreadyDecrypted )
			{
				// Primary key: KeyX 0x2C with the original signature-derived KeyY.
				var keyY = partition.AsSpan ( 0 , 16 );
				primaryKey = KeyScrambler.Derive ( NcchKeys.KeyX_0x2C , keyY );
				byte cryptoMethod = partition [ OFFSET_FLAGS + FLAG_KEYX ];

				// Secondary key uses an alternate KeyX (for >=7.0) and either:
				//   (a) the same original KeyY, or
				//   (b) a SeedCrypto-derived KeyY  =  SHA256(originalKeyY || seed)[:16]
				// controlled by the SeedCrypto flag (otherFlag bit 5).
				byte [] secondaryKeyY;
				if ( usesSeedCrypto )
				{
					ulong programId = BinaryUtils.ReadU64Le ( partition.AsSpan ( OFFSET_PROGRAM_ID , 8 ) );
					if ( !seedDb!.TryGetSeed ( programId , out var seed ) )
						throw new InvalidDataException (
							$"NCCH uses SeedCrypto but no seed for programId 0x{programId:X16} found in {seedDb.Source}." );
					// Cross-check the seed against the NCCH header's seed_checksum.
					var seedChecksum = partition.AsSpan ( OFFSET_SEED_CHECKSUM , 4 );
					if ( !SeedDb.VerifySeed ( seed , programId , seedChecksum ) )
						throw new InvalidDataException (
							$"Seed for programId 0x{programId:X16} found in seeddb but checksum mismatch -- " +
							$"the seeddb entry is wrong or doesn't match this NCCH." );
					secondaryKeyY = SeedDb.DeriveSeededKeyY ( keyY , seed );
					log?.Invoke ( $"  SeedCrypto: programId=0x{programId:X16}, seeded KeyY derived" );
				}
				else
				{
					secondaryKeyY = keyY.ToArray ();
				}
				secondaryKey = KeyScrambler.Derive ( NcchKeys.SecondaryKeyXFor ( cryptoMethod ) , secondaryKeyY );
				log?.Invoke ( $"  cryptoMethod=0x{cryptoMethod:X2}, blockSize=0x{blockSize:X}, titleId=0x{titleId:X16}" );

				// ---- ExHeader + AccessDescriptor ----
				uint exhdrSize = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_EXHDR_SZ , 4 ) );
				if ( exhdrSize > 0 )
				{
					int exhdrOff = NcchHeaderSize;
					int totalSize = ( int ) exhdrSize + 0x400; // ExHdr + AccessDesc
					var ctr = MakeCounter ( titleId , CTR_REGION_EXHDR );
					AesCtr.CryptInPlace ( primaryKey , ctr , partition , exhdrOff , totalSize );
					log?.Invoke ( $"  ExHdr+AcexDesc decrypted: 0x{exhdrOff:X}..0x{exhdrOff + totalSize:X}" );
				}

				// ---- ExeFs ----
				uint exefsOffsetUnits = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_EXEFS_OFF , 4 ) );
				uint exefsSizeUnits = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_EXEFS_SZ , 4 ) );
				if ( exefsSizeUnits > 0 )
				{
					int exefsOff = ( int ) ( ( long ) exefsOffsetUnits * blockSize );
					int exefsSize = ( int ) ( ( long ) exefsSizeUnits * blockSize );
					DecryptExeFs ( partition , exefsOff , exefsSize , primaryKey , secondaryKey , titleId , log );
				}

				// ---- RomFs ----
				uint romfsOffsetUnits = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_ROMFS_OFF , 4 ) );
				uint romfsSizeUnits = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_ROMFS_SZ , 4 ) );
				if ( romfsSizeUnits > 0 )
				{
					int romfsOff = ( int ) ( ( long ) romfsOffsetUnits * blockSize );
					int romfsSize = ( int ) ( ( long ) romfsSizeUnits * blockSize );
					var ctr = MakeCounter ( titleId , CTR_REGION_ROMFS );
					AesCtr.CryptInPlace ( secondaryKey , ctr , partition , romfsOff , romfsSize );
					log?.Invoke ( $"  RomFs decrypted: 0x{romfsOff:X}..0x{romfsOff + romfsSize:X}" );
				}

				partition [ OFFSET_FLAGS + FLAG_OTHER ] = ( byte ) ( partition [ OFFSET_FLAGS + FLAG_OTHER ] | OTHER_NO_CRYPTO );
				partition [ OFFSET_FLAGS + FLAG_KEYX ] = 0;
			}
			else
			{
				log?.Invoke ( "  NCCH already decrypted (NoCrypto bit set), skipping AES-CTR." );
			}

			// ---- Patch CXI ExHeader to mark "lives on SD card" + recompute NCCH exhdrHash ----
			// codeSetInfo.flag bit 1 (useOnSd) is cleared in cart NCCH but expected to be set
			// when the title is installed via CIA. Reference CIAs from working tools always have
			// this bit set; without it HOME Menu / loader can mishandle storage paths.
			// After flipping the bit we re-hash the ExHeader region (covered by NCCH.exhdrHash).
			if ( !isCfa )
			{
				uint exhdrSize = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_EXHDR_SZ , 4 ) );
				if ( exhdrSize > 0 )
				{
					int exhdrOff = NcchHeaderSize;
					int flagOff = exhdrOff + 0x0D; // codeSetInfo.flag, byte offset within ExHeader
					byte before = partition [ flagOff ];
					partition [ flagOff ] = ( byte ) ( before | 0x02 ); // useOnSd

					// Recompute SHA-256 over [exhdr, exhdr+exhdrSize) and stamp into NCCH header.
					var newHash = CryptoHelpers.Sha256 ( partition.AsSpan ( exhdrOff , ( int ) exhdrSize ) );
					newHash.AsSpan ().CopyTo ( partition.AsSpan ( 0x160 , 0x20 ) );
					if ( before != partition [ flagOff ] )
						log?.Invoke ( $"  ExHeader codeSetInfo.flag patched: 0x{before:X2}->0x{partition [ flagOff ]:X2}, exhdrHash recomputed" );
				}
			}

			// ---- Now parse the (plaintext) ExHeader and ExeFs to extract metadata ----
			return ParseDecrypted ( partition , isCfa , blockSize );
		}

		private static DecryptedNcch ParseDecrypted ( byte [] partition , bool isCfa , int blockSize )
		{
			byte []? dependencyList = null;
			byte []? coreVersion = null;
			ulong saveDataSize = 0;
			byte []? iconBytes = null;

			uint exhdrSize = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_EXHDR_SZ , 4 ) );
			if ( !isCfa && exhdrSize > 0 )
			{
				int exhdrOff = NcchHeaderSize;
				// Defensive: ensure ExHeader extends to at least the ACI start (0x200) so
				// we can read coreVersion. CXIs always have 0x400, but check just in case.
				if ( partition.Length >= exhdrOff + 0x210 )
				{
					dependencyList = partition.AsSpan ( exhdrOff + EXHDR_DEPENDENCY_LIST_OFF , EXHDR_DEPENDENCY_LIST_LEN ).ToArray ();
					saveDataSize = BinaryUtils.ReadU64Le ( partition.AsSpan ( exhdrOff + EXHDR_SAVEDATA_SIZE_OFF , 8 ) );
					coreVersion = partition.AsSpan ( exhdrOff + EXHDR_CORE_VERSION_OFF , 4 ).ToArray ();
				}
			}

			uint exefsOffsetUnits = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_EXEFS_OFF , 4 ) );
			uint exefsSizeUnits = BinaryUtils.ReadU32Le ( partition.AsSpan ( OFFSET_EXEFS_SZ , 4 ) );
			if ( exefsSizeUnits > 0 )
			{
				int exefsOff = ( int ) ( ( long ) exefsOffsetUnits * blockSize );
				iconBytes = TryExtractExeFsFile ( partition , exefsOff , "icon" );
			}

			return new DecryptedNcch
			{
				PartitionBytes = partition ,
				IsCfa = isCfa ,
				DependencyList = dependencyList ,
				CoreVersion = coreVersion ,
				SaveDataSize = saveDataSize ,
				IconBytes = iconBytes ,
			};
		}

		// Returns the exact-size bytes of an ExeFs file by name, or null if not present.
		// ExeFs header (now plaintext) is at exefsOff and lists 10 entries.
		private static byte []? TryExtractExeFsFile ( byte [] partition , int exefsOff , string fileName )
		{
			for ( int i = 0 ; i < ExeFsFileEntryCount ; i++ )
			{
				int entryOff = exefsOff + i * 0x10;
				uint fileOffset = BinaryUtils.ReadU32Le ( partition.AsSpan ( entryOff + 8 , 4 ) );
				uint fileSize = BinaryUtils.ReadU32Le ( partition.AsSpan ( entryOff + 12 , 4 ) );
				if ( fileSize == 0 )
					continue;

				var nameBytes = partition.AsSpan ( entryOff , 8 );
				int nameLen = nameBytes.IndexOf ( ( byte ) 0 );
				if ( nameLen < 0 )
					nameLen = 8;
				string name = Encoding.ASCII.GetString ( nameBytes [ ..nameLen ] );
				if ( name != fileName )
					continue;

				int absOff = exefsOff + ExeFsHeaderSize + ( int ) fileOffset;
				if ( absOff + fileSize > partition.Length )
					return null;
				return partition.AsSpan ( absOff , ( int ) fileSize ).ToArray ();
			}
			return null;
		}

		private static void DecryptExeFs ( byte [] partition , int exefsOff , int exefsSize ,
										 byte [] primaryKey , byte [] secondaryKey , ulong titleId ,
										 Action<string>? log )
		{
			var hdrCtr = MakeCounter ( titleId , CTR_REGION_EXEFS );
			AesCtr.CryptInPlace ( primaryKey , hdrCtr , partition , exefsOff , ExeFsHeaderSize );
			log?.Invoke ( $"  ExeFs header decrypted: 0x{exefsOff:X}..0x{exefsOff + ExeFsHeaderSize:X}" );

			for ( int i = 0 ; i < ExeFsFileEntryCount ; i++ )
			{
				int entryOff = exefsOff + i * 0x10;
				uint fileOffsetInExefs = BinaryUtils.ReadU32Le ( partition.AsSpan ( entryOff + 8 , 4 ) );
				uint fileSize = BinaryUtils.ReadU32Le ( partition.AsSpan ( entryOff + 12 , 4 ) );
				if ( fileSize == 0 )
					continue;

				var nameBytes = partition.AsSpan ( entryOff , 8 );
				int nameLen = nameBytes.IndexOf ( ( byte ) 0 );
				if ( nameLen < 0 )
					nameLen = 8;
				string name = Encoding.ASCII.GetString ( nameBytes [ ..nameLen ] );

				byte [] key = ( name == "icon" || name == "banner" ) ? primaryKey : secondaryKey;
				int absFileOffsetInExefs = ( int ) fileOffsetInExefs + ExeFsHeaderSize;
				int absOffset = exefsOff + absFileOffsetInExefs;
				int paddedSize = ( int ) BinaryUtils.Align ( ( int ) fileSize , 0x200 );
				int safeSize = Math.Min ( paddedSize , exefsOff + exefsSize - absOffset );

				var ctr = MakeCounter ( titleId , CTR_REGION_EXEFS );
				AesCtr.AddBlockOffset ( ctr , ( ulong ) ( absFileOffsetInExefs / 16 ) );
				AesCtr.CryptInPlace ( key , ctr , partition , absOffset , safeSize );

				// Zero the trailing padding within the file's media-aligned slot
				// (bytes from `fileSize` to `paddedSize`). The cart stores encrypted
				// garbage there for AES alignment, but a clean output zeros it --
				// matches the convention seen in known-good reference CIAs.
				if ( ( int ) fileSize < safeSize )
				{
					int padOff = absOffset + ( int ) fileSize;
					int padLen = safeSize - ( int ) fileSize;
					Array.Clear ( partition , padOff , padLen );
				}

				log?.Invoke ( $"  ExeFs/{name} decrypted: 0x{absOffset:X}+0x{fileSize:X} (slot 0x{safeSize:X}) key={( key == primaryKey ? "primary" : "secondary" )}" );
			}
		}

		private static byte [] MakeCounter ( ulong titleId , byte region )
		{
			var ctr = new byte [ 16 ];
			BinaryUtils.WriteU64Be ( ctr.AsSpan ( 0 , 8 ) , titleId );
			ctr [ 8 ] = region;
			return ctr;
		}
	}
}
