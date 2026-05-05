namespace Tds2Cia
{
	internal sealed class NcchHeader
	{
		public const int Size = 0x200;

		public byte [] Raw { get; }

		public NcchHeader ( byte [] raw )
		{
			if ( raw.Length < Size )
				throw new ArgumentException ( $"NCCH header buffer too small: {raw.Length}" );
			Raw = raw;
		}

		public ReadOnlySpan<byte> Magic => Raw.AsSpan ( 0x100 , 4 );
		public uint NcchSizeUnits => BinaryUtils.ReadU32Le ( Raw.AsSpan ( 0x104 , 4 ) );
		public ulong PartitionId => BinaryUtils.ReadU64Le ( Raw.AsSpan ( 0x108 , 8 ) );
		public ulong ProgramId => BinaryUtils.ReadU64Le ( Raw.AsSpan ( 0x118 , 8 ) );
		public ReadOnlySpan<byte> ProductCode => Raw.AsSpan ( 0x150 , 0x10 );
		public uint ExHdrSize => BinaryUtils.ReadU32Le ( Raw.AsSpan ( 0x180 , 4 ) );
		public byte FlagContentType => Raw [ 0x18D ];
		public byte FlagContentBlockSize => Raw [ 0x18E ];
		public byte FlagOther => Raw [ 0x18F ];

		public bool IsNcch =>
			Magic [ 0 ] == ( byte ) 'N' && Magic [ 1 ] == ( byte ) 'C' &&
			Magic [ 2 ] == ( byte ) 'C' && Magic [ 3 ] == ( byte ) 'H';

		// CFA (CTR File Archive) vs CXI (CTR Executable Image): low 2 bits of ContentType.
		//   form_SimpleContent (=1) -> CFA. CXI has form 2 or 3.
		public bool IsCfa => ( FlagContentType & 0x03 ) == 0x01;

		// High 6 bits of ContentType encode the title kind. SystemUpdate=1, ExtendedSystemUpdate=5.
		public bool IsUpdateCfa
		{
			get
			{
				int kind = FlagContentType >> 2;
				return kind == 1 || kind == 5;
			}
		}

		// OtherFlag bit 2 (0x04) = NoCrypto. When set, NCCH content is plaintext.
		public bool IsEncrypted => ( FlagOther & 0x04 ) == 0;

		public uint MediaUnit => 1u << ( FlagContentBlockSize + 9 );

		public ulong NcchByteSize => ( ulong ) NcchSizeUnits * MediaUnit;
	}
}
