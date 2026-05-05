using System.Diagnostics;

namespace Tds2Cia
{
	internal sealed class ConverterOptions
	{
		public required string InputPath { get; init; }
		public required string OutputPath { get; init; }
		public required KeyBundle Keys { get; init; }
		public SeedDb? SeedDb { get; init; }
		// Default OFF: matches the convention of known-good homebrew/CFW CIAs.
		// When false, content is stored verbatim from the source partition (the inner
		// NCCH stays NCCH-encrypted; the 3DS decrypts at runtime using its hardware
		// NCCH keys), and the CIA-level title key encryption is skipped.
		// Setting true performs eShop-style AES-CBC encryption with a random title key.
		public bool EncryptContent { get; init; } = false;

		// Default ON: decrypt NCCH and set NoCrypto flag, matching the convention of
		// known-good homebrew/extracted CIAs. Requires `NcchKeys` (public retail KeyX).
		// Mutually exclusive with EncryptContent (CIA-level title-key encryption).
		public bool DecryptNcch { get; init; } = true;
		public bool IncludeUpdate { get; init; } = false;
		public byte CommonKeyId { get; init; } = 0;
		public bool Verbose { get; init; } = true;
	}

	internal static class CciToCiaConverter
	{
		private const int CiaAlign = 0x40;
		private const int ContentAlign = 0x10;
		private const int CiaHeaderSize = 0x2020;
		private const int ContentIndexBitmap = 0x2000;

		public static void Run ( ConverterOptions opts )
		{
			var sw = Stopwatch.StartNew ();
			using var cci = CciReader.Open ( opts.InputPath );

			var picked = new List<CciPartition> ();
			foreach ( var p in cci.Partitions )
			{
				if ( p.Index != 0 && p.NcchHeader.IsUpdateCfa && !opts.IncludeUpdate )
				{
					Log ( opts , $"[CIA] Skipping update partition {p.Index}" );
					continue;
				}
				picked.Add ( p );
			}

			ulong titleId = cci.Partitions [ 0 ].NcchHeader.PartitionId;
			ushort titleVersion = 0;

			Log ( opts , $"[CIA] Input  : {opts.InputPath}" );
			Log ( opts , $"[CIA] Output : {opts.OutputPath}" );
			Log ( opts , $"[CIA] Key    : {opts.Keys.Source}" );
			Log ( opts , $"[CIA] TitleID: {titleId:X16}" );
			Log ( opts , $"[CIA] Partitions selected: {picked.Count} (of {cci.Partitions.Count})" );

			byte [] certChain = CertChain.BuildChain ();

			var planned = new List<PlannedContent> ();
			for ( int i = 0 ; i < picked.Count ; i++ )
			{
				var p = picked [ i ];
				planned.Add ( new PlannedContent
				{
					Source = p ,
					// Sequential IDs match the convention used by retail and well-formed homebrew CIAs.
					Id = ( uint ) i ,
					Index = ( ushort ) p.Index ,
					PaddedSize = BinaryUtils.Align ( p.Size , ContentAlign ) ,
					Flags = opts.EncryptContent ? TmdBuilder.ContentFlag_Encrypted : ( ushort ) 0 ,
				} );
			}

			// Random title key, only meaningful when EncryptContent=true.
			// When EncryptContent=false the ticket field is filled with 0xFF instead
			// (matching known-good "no-encrypt" homebrew CIAs).
			byte [] titleKey = CryptoHelpers.RandomBytes ( 16 );
			if ( opts.EncryptContent )
				Log ( opts , $"[CIA] Title key (plain): {System.Convert.ToHexString ( titleKey )}" );

			byte [] ticket = TicketBuilder.Build ( new TicketBuildInput
			{
				TitleId = titleId ,
				TitleVersion = titleVersion ,
				CommonKeyId = opts.CommonKeyId ,
				CommonKey = opts.Keys.CommonKey ,
				EncryptTitleKey = opts.EncryptContent ,
				TitleKey = titleKey ,
				ContentIndices = planned.Select ( c => c.Index ).ToArray () ,
			} );

			Directory.CreateDirectory ( Path.GetDirectoryName ( Path.GetFullPath ( opts.OutputPath ) ) ?? "." );
			using var fs = new FileStream ( opts.OutputPath , FileMode.Create , FileAccess.Write , FileShare.None , 1 << 20 );

			// Reserve cia header (zero placeholder, will overwrite at end).
			fs.Write ( new byte [ CiaHeaderSize ] );
			PadToAlign ( fs , CiaAlign );

			long certChainOffset = fs.Position;
			fs.Write ( certChain );
			PadToAlign ( fs , CiaAlign );

			long ticketOffset = fs.Position;
			fs.Write ( ticket );
			PadToAlign ( fs , CiaAlign );

			// Reserve TMD region (we know the size from N) -- patch in after hashing content.
			long tmdOffset = fs.Position;
			int tmdSize = ComputeTmdSize ( planned.Count );
			fs.Write ( new byte [ tmdSize ] );
			PadToAlign ( fs , CiaAlign );

			long contentOffset = fs.Position;
			long totalContentSize = 0;
			var contentHashes = new byte [ planned.Count ] [];
			// Captured from content[0]'s decryption result, used to populate Meta + TMD.savedataSize.
			StreamingNcchInfo? primaryNcch = null;

			for ( int i = 0 ; i < planned.Count ; i++ )
			{
				var c = planned [ i ];
				string mode = opts.EncryptContent ? "(enc)" : ( opts.DecryptNcch ? "(decrypt)" : "(passthrough)" );
				Log ( opts , $"[CIA] Content {i}: index={c.Index} src=0x{c.Source.Size:X} padded=0x{c.PaddedSize:X} {mode}" );

				var hash = new byte [ 32 ];

				if ( opts.EncryptContent )
				{
					using var partStream = cci.OpenPartitionStream ( c.Source );
					var paddedStream = new ZeroPaddedStream ( partStream , c.PaddedSize );
					var iv = new byte [ 16 ];
					BinaryUtils.WriteU16Be ( iv.AsSpan ( 0 , 2 ) , c.Index );
					CryptoHelpers.AesCbcEncryptStream ( titleKey , iv , paddedStream , c.PaddedSize , fs , hash );
				}
				else if ( opts.DecryptNcch )
				{
					// Stream-process the partition: read/decrypt/zero-pad/write in chunks.
					// No multi-GB byte[] allocation -- works for arbitrary partition sizes
					// including 3+ GB partitions on 4 GB carts (e.g. MH4U).
					var info = StreamingNcchProcessor.Process (
						cci.BaseStream ,
						inputOffset: c.Source.Offset ,
						partitionSize: c.PaddedSize ,
						output: fs ,
						seedDb: opts.SeedDb ,
						verbose: opts.Verbose ,
						log: msg => Log ( opts , msg ) );
					if ( i == 0 )
						primaryNcch = info;
					hash = info.ContentSha256;
				}
				else
				{
					using var partStream = cci.OpenPartitionStream ( c.Source );
					var paddedStream = new ZeroPaddedStream ( partStream , c.PaddedSize );
					CryptoHelpers.StreamCopyHashing ( paddedStream , c.PaddedSize , fs , hash );
				}

				contentHashes [ i ] = hash;
				totalContentSize += c.PaddedSize;
			}

			long contentEnd = fs.Position;
			Debug.Assert ( contentEnd == contentOffset + totalContentSize );

			// Build the optional Meta section from content[0]'s decrypted ExHeader/ExeFs.
			byte []? meta = primaryNcch is null ? null : MetaBuilder.Build ( primaryNcch );
			if ( meta is not null )
			{
				PadToAlign ( fs , CiaAlign );
				fs.Write ( meta );
				Log ( opts , $"[CIA] Meta region written: 0x{meta.Length:X} bytes (icon size 0x{meta.Length - MetaBuilder.FixedSize:X})" );
			}

			// Pull savedataSize from the real ExHeader if we got one. Falls back to 0.
			uint saveDataSize = primaryNcch is null ? 0 : ( uint ) ( primaryNcch.SaveDataSize & 0xFFFFFFFF );

			// Write TMD now that hashes are known.
			byte [] tmd = TmdBuilder.Build ( new TmdBuildInput
			{
				TitleId = titleId ,
				TitleVersion = titleVersion ,
				TitleType = 0x40 ,
				SaveDataSize = saveDataSize ,
				Contents = planned.Select ( ( c , i ) => new TmdContentEntry
				{
					Id = c.Id ,
					Index = c.Index ,
					Flags = c.Flags ,
					Size = ( ulong ) c.PaddedSize ,
					Sha256 = contentHashes [ i ] ,
				} ).ToArray () ,
			} );
			if ( tmd.Length != tmdSize )
				throw new InvalidOperationException ( $"TMD size mismatch: predicted {tmdSize}, got {tmd.Length}" );
			fs.Position = tmdOffset;
			fs.Write ( tmd );

			// Patch the cia header at offset 0 (now includes correct metaSize).
			byte [] ciaHdr = BuildCiaHeader ( certChain.Length , ticket.Length , tmd.Length ,
										   meta?.Length ?? 0 ,
										   totalContentSize ,
										   planned.Select ( c => c.Index ) );
			fs.Position = 0;
			fs.Write ( ciaHdr );

			fs.Flush ();
			sw.Stop ();
			Log ( opts , $"[CIA] Done in {sw.Elapsed.TotalSeconds:F2}s, file size 0x{fs.Length:X}" );
		}

		private static byte [] BuildCiaHeader ( int certSize , int tikSize , int tmdSize , int metaSize , long contentTotalSize , IEnumerable<ushort> contentIndices )
		{
			var hdr = new byte [ CiaHeaderSize ];
			BinaryUtils.WriteU32Le ( hdr.AsSpan ( 0x00 , 4 ) , CiaHeaderSize );
			BinaryUtils.WriteU16Le ( hdr.AsSpan ( 0x04 , 2 ) , 0 ); // type
			BinaryUtils.WriteU16Le ( hdr.AsSpan ( 0x06 , 2 ) , 0 ); // version
			BinaryUtils.WriteU32Le ( hdr.AsSpan ( 0x08 , 4 ) , ( uint ) certSize );
			BinaryUtils.WriteU32Le ( hdr.AsSpan ( 0x0C , 4 ) , ( uint ) tikSize );
			BinaryUtils.WriteU32Le ( hdr.AsSpan ( 0x10 , 4 ) , ( uint ) tmdSize );
			BinaryUtils.WriteU32Le ( hdr.AsSpan ( 0x14 , 4 ) , ( uint ) metaSize );
			BinaryUtils.WriteU64Le ( hdr.AsSpan ( 0x18 , 8 ) , ( ulong ) contentTotalSize );
			var bitmap = hdr.AsSpan ( 0x20 , ContentIndexBitmap );
			foreach ( var idx in contentIndices )
			{
				int byteOff = idx / 8;
				int bit = 7 - ( idx & 7 ); // mirrors makerom: 0x80 >> (idx & 7)
				bitmap [ byteOff ] |= ( byte ) ( 1 << bit );
			}
			return hdr;
		}

		private static int ComputeTmdSize ( int contentCount )
		{
			return 0x140 + 0xC4 + 64 * 0x24 + contentCount * 0x30;
		}

		private static byte [] ReadPartitionPadded ( CciReader cci , CciPartition p , long paddedSize )
		{
			var buf = new byte [ paddedSize ];
			using var src = cci.OpenPartitionStream ( p );
			int read = 0;
			while ( read < p.Size )
			{
				int got = src.Read ( buf , read , ( int ) p.Size - read );
				if ( got <= 0 )
					throw new EndOfStreamException ( "Partition shorter than expected." );
				read += got;
			}
			// bytes beyond p.Size up to paddedSize remain zero-initialized
			return buf;
		}

		private static void PadToAlign ( FileStream fs , int alignment )
		{
			long pos = fs.Position;
			long aligned = BinaryUtils.Align ( pos , alignment );
			if ( aligned > pos )
			{
				Span<byte> zeros = stackalloc byte [ ( int ) ( aligned - pos ) ];
				zeros.Clear ();
				fs.Write ( zeros );
			}
		}

		private static void Log ( ConverterOptions opts , string msg )
		{
			if ( opts.Verbose )
				Console.WriteLine ( msg );
		}

		private sealed class PlannedContent
		{
			public required CciPartition Source { get; init; }
			public required uint Id { get; init; }
			public required ushort Index { get; init; }
			public required long PaddedSize { get; init; }
			public required ushort Flags { get; init; }
		}
	}

	// CCI partitions are 0x200-aligned; CIA contents need 0x10 alignment. Real partition data
	// may end before the partition's media-unit-aligned end (trailing 0xFF or 0x00). We always
	// stream up to the 0x10-aligned padded size, padding short reads with zeros.
	internal sealed class ZeroPaddedStream : Stream
	{
		private readonly Stream _inner;
		private readonly long _target;
		private long _read;

		public ZeroPaddedStream ( Stream inner , long target )
		{
			_inner = inner;
			_target = target;
		}

		public override bool CanRead => true;
		public override bool CanSeek => false;
		public override bool CanWrite => false;
		public override long Length => _target;
		public override long Position
		{
			get => _read;
			set => throw new NotSupportedException ();
		}

		public override int Read ( byte [] buffer , int offset , int count )
		{
			long remaining = _target - _read;
			if ( remaining <= 0 )
				return 0;
			int want = ( int ) Math.Min ( count , remaining );

			int got = _inner.Read ( buffer , offset , want );
			if ( got < want )
			{
				Array.Clear ( buffer , offset + got , want - got );
				got = want;
			}
			_read += got;
			return got;
		}

		public override void Flush () { }
		public override long Seek ( long offset , SeekOrigin origin ) => throw new NotSupportedException ();
		public override void SetLength ( long value ) => throw new NotSupportedException ();
		public override void Write ( byte [] buffer , int offset , int count ) => throw new NotSupportedException ();
	}
}
