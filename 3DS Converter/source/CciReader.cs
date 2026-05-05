namespace Tds2Cia
{
	internal sealed class CciPartition
	{
		public required int Index { get; init; }
		public required long Offset { get; init; }
		public required long Size { get; init; }
		public required NcchHeader NcchHeader { get; init; }
	}

	internal sealed class CciReader : IDisposable
	{
		public const int CciHeaderSize = 0x200;
		public const int PartitionCount = 8;

		private readonly FileStream _stream;
		private readonly byte [] _header;

		public ulong MediaId { get; }
		public byte MediaBlockSizeFlag { get; }
		public uint MediaUnit { get; }
		public IReadOnlyList<CciPartition> Partitions { get; }

		private CciReader ( FileStream stream , byte [] header , IReadOnlyList<CciPartition> partitions , ulong mediaId , byte mediaBlockFlag , uint mediaUnit )
		{
			_stream = stream;
			_header = header;
			Partitions = partitions;
			MediaId = mediaId;
			MediaBlockSizeFlag = mediaBlockFlag;
			MediaUnit = mediaUnit;
		}

		public static CciReader Open ( string path )
		{
			var fs = new FileStream ( path , FileMode.Open , FileAccess.Read , FileShare.Read );
			try
			{
				if ( fs.Length < CciHeaderSize )
					throw new InvalidDataException ( "File is too small to be a .3ds/.cci image." );

				var header = new byte [ CciHeaderSize ];
				fs.ReadExactly ( header , 0 , header.Length );

				// Magic at offset 0x100 = "NCSD"
				if ( header [ 0x100 ] != 'N' || header [ 0x101 ] != 'C' || header [ 0x102 ] != 'S' || header [ 0x103 ] != 'D' )
					throw new InvalidDataException ( "Not an NCSD/CCI file (missing 'NCSD' magic)." );

				// flags[8] at offset 0x188; flags[6] = MEDIA_BLOCK_SIZE
				byte mediaBlockFlag = header [ 0x188 + 6 ];
				byte platform = header [ 0x188 + 4 ];
				byte mediaType = header [ 0x188 + 5 ];
				if ( platform != 1 ) // CTR
					throw new InvalidDataException ( $"Unsupported NCSD platform: 0x{platform:X2} (expected 0x01 = CTR)." );
				if ( mediaType != 1 && mediaType != 2 ) // CARD1 / CARD2
					throw new InvalidDataException ( $"Unsupported NCSD media type: 0x{mediaType:X2} (expected 0x01 or 0x02)." );

				uint mediaUnit = 1u << ( mediaBlockFlag + 9 );
				ulong mediaId = BinaryUtils.ReadU64Le ( header.AsSpan ( 0x108 , 8 ) );

				var partitions = new List<CciPartition> ();

				// ncch_offsetsize offset_sizeTable[8] at offset 0x120; each entry is 8 bytes (offset + size, both u32)
				for ( int i = 0 ; i < PartitionCount ; i++ )
				{
					int entryOffset = 0x120 + i * 8;
					uint offUnits = BinaryUtils.ReadU32Le ( header.AsSpan ( entryOffset , 4 ) );
					uint sizeUnits = BinaryUtils.ReadU32Le ( header.AsSpan ( entryOffset + 4 , 4 ) );
					if ( sizeUnits == 0 )
						continue;

					long offset = ( long ) offUnits * mediaUnit;
					long size = ( long ) sizeUnits * mediaUnit;
					if ( offset < 0 || offset + size > fs.Length )
						throw new InvalidDataException (
							$"Partition {i} extends beyond file (offset=0x{offset:X}, size=0x{size:X}, file=0x{fs.Length:X})." );

					fs.Position = offset;
					var ncchBuf = new byte [ NcchHeader.Size ];
					fs.ReadExactly ( ncchBuf , 0 , ncchBuf.Length );
					var ncch = new NcchHeader ( ncchBuf );
					if ( !ncch.IsNcch )
						throw new InvalidDataException ( $"Partition {i} does not contain a valid NCCH header." );

					partitions.Add ( new CciPartition
					{
						Index = i ,
						Offset = offset ,
						Size = size ,
						NcchHeader = ncch ,
					} );
				}

				if ( partitions.Count == 0 || partitions [ 0 ].Index != 0 )
					throw new InvalidDataException ( "CCI must contain partition 0 (executable image)." );

				return new CciReader ( fs , header , partitions , mediaId , mediaBlockFlag , mediaUnit );
			}
			catch
			{
				fs.Dispose ();
				throw;
			}
		}

		public Stream OpenPartitionStream ( CciPartition p )
		{
			_stream.Position = p.Offset;
			return new SubStream ( _stream , p.Offset , p.Size );
		}

		// Expose the underlying random-access stream for the streaming NCCH processor.
		// The processor needs to seek between regions (NCCH header / ExHeader / ExeFs
		// header sit at non-contiguous offsets), so a sequential SubStream wouldn't do.
		public Stream BaseStream => _stream;

		public void Dispose ()
		{
			_stream.Dispose ();
		}
	}

	internal sealed class SubStream : Stream
	{
		private readonly Stream _inner;
		private readonly long _origin;
		private readonly long _length;
		private long _pos;

		public SubStream ( Stream inner , long origin , long length )
		{
			_inner = inner;
			_origin = origin;
			_length = length;
		}

		public override bool CanRead => true;
		public override bool CanSeek => false;
		public override bool CanWrite => false;
		public override long Length => _length;
		public override long Position
		{
			get => _pos;
			set => throw new NotSupportedException ();
		}

		public override int Read ( byte [] buffer , int offset , int count )
		{
			long remaining = _length - _pos;
			if ( remaining <= 0 )
				return 0;
			int want = ( int ) Math.Min ( count , remaining );
			_inner.Position = _origin + _pos;
			int read = _inner.Read ( buffer , offset , want );
			_pos += read;
			return read;
		}

		public override void Flush () { }
		public override long Seek ( long offset , SeekOrigin origin ) => throw new NotSupportedException ();
		public override void SetLength ( long value ) => throw new NotSupportedException ();
		public override void Write ( byte [] buffer , int offset , int count ) => throw new NotSupportedException ();
	}
}
