using System.Security.Cryptography;

using Xunit;

namespace Tds2Cia.Tests
{
	public class TmdBuilderTests
	{
		private const int SigBlockSize = 0x140;
		private const int TmdHeaderSize = 0xC4;
		private const int InfoRecordSize = 0x24;
		private const int InfoRecordCount = 64;
		private const int ContentRecordSize = 0x30;

		private static TmdBuildInput SampleInput ( int contentCount = 1 ) => new ()
		{
			TitleId = 0x0004000000ABCDEFUL ,
			TitleVersion = 0x200 ,
			TitleType = 0x40 ,
			SaveDataSize = 0 ,
			Contents = Enumerable.Range ( 0 , contentCount ).Select ( i => new TmdContentEntry
			{
				Id = ( uint ) ( 0xC0FFEE00 + i ) ,
				Index = ( ushort ) i ,
				Flags = TmdBuilder.ContentFlag_Encrypted ,
				Size = ( ulong ) ( ( i + 1 ) * 0x10000 ) ,
				Sha256 = SHA256.HashData ( new byte [] { ( byte ) i } ) ,
			} ).ToArray () ,
		};

		[Theory]
		[InlineData ( 1 )]
		[InlineData ( 2 )]
		[InlineData ( 8 )]
		public void Build_HasExpectedSize ( int contentCount )
		{
			byte [] tmd = TmdBuilder.Build ( SampleInput ( contentCount ) );
			int expected = SigBlockSize + TmdHeaderSize + InfoRecordSize * InfoRecordCount + ContentRecordSize * contentCount;
			Assert.Equal ( expected , tmd.Length );
		}

		[Fact]
		public void Build_SigType_IsRsa2048Sha256 ()
		{
			byte [] tmd = TmdBuilder.Build ( SampleInput () );
			Assert.Equal ( 0x00010004u , BinaryUtils.ReadU32Be ( tmd.AsSpan ( 0 , 4 ) ) );
		}

		[Fact]
		public void Build_SigData_IsAllOxFF ()
		{
			// Pinned: AM rejects all-zero "unsigned" TMDs. 0xFF is the recognized
			// fake-sig pattern that CFW sig-patches accept.
			byte [] tmd = TmdBuilder.Build ( SampleInput () );
			var sigData = tmd.AsSpan ( 4 , 0x100 );
			for ( int i = 0 ; i < sigData.Length ; i++ )
				Assert.Equal ( 0xFF , sigData [ i ] );
		}

		[Fact]
		public void Build_HeaderEmbedsTitleIdBigEndian ()
		{
			byte [] tmd = TmdBuilder.Build ( SampleInput () );
			ulong titleId = BinaryUtils.ReadU64Be ( tmd.AsSpan ( SigBlockSize + 0x4C , 8 ) );
			Assert.Equal ( 0x0004000000ABCDEFUL , titleId );
		}

		[Fact]
		public void Build_HeaderEmbedsTitleVersionAndContentCount ()
		{
			byte [] tmd = TmdBuilder.Build ( SampleInput ( 3 ) );
			ushort version = BinaryUtils.ReadU16Be ( tmd.AsSpan ( SigBlockSize + 0x9C , 2 ) );
			ushort count = BinaryUtils.ReadU16Be ( tmd.AsSpan ( SigBlockSize + 0x9E , 2 ) );
			Assert.Equal ( 0x200 , version );
			Assert.Equal ( 3 , count );
		}

		[Fact]
		public void Build_HasCorrectIssuer ()
		{
			byte [] tmd = TmdBuilder.Build ( SampleInput () );
			var issuer = System.Text.Encoding.ASCII.GetString ( tmd , SigBlockSize , CertChain.TmdIssuer.Length );
			Assert.Equal ( CertChain.TmdIssuer , issuer );
		}

		[Fact]
		public void Build_ContentRecord_FieldsAreBigEndian ()
		{
			var input = SampleInput ( 1 );
			byte [] tmd = TmdBuilder.Build ( input );
			int contentOff = SigBlockSize + TmdHeaderSize + InfoRecordSize * InfoRecordCount;

			Assert.Equal ( 0xC0FFEE00u , BinaryUtils.ReadU32Be ( tmd.AsSpan ( contentOff + 0x00 , 4 ) ) ); // id
			Assert.Equal ( ( ushort ) 0 , BinaryUtils.ReadU16Be ( tmd.AsSpan ( contentOff + 0x04 , 2 ) ) );  // index
			Assert.Equal ( ( ushort ) TmdBuilder.ContentFlag_Encrypted , BinaryUtils.ReadU16Be ( tmd.AsSpan ( contentOff + 0x06 , 2 ) ) ); // flags
			Assert.Equal ( ( ulong ) 0x10000 , BinaryUtils.ReadU64Be ( tmd.AsSpan ( contentOff + 0x08 , 8 ) ) ); // size
			Assert.Equal ( input.Contents [ 0 ].Sha256 , tmd.AsSpan ( contentOff + 0x10 , 0x20 ).ToArray () );
		}

		// Hash chain integrity: header.infoRecordHash == SHA256(infoRecords),
		//                      infoRecord[0].contentChunkHash == SHA256(contentRecords).
		// This is the on-disk invariant that 3DS firmware verifies; if it breaks, no install.
		[Fact]
		public void Build_HashChain_IsConsistent ()
		{
			byte [] tmd = TmdBuilder.Build ( SampleInput ( 3 ) );

			int infoOff = SigBlockSize + TmdHeaderSize;
			int contentOff = infoOff + InfoRecordSize * InfoRecordCount;
			int contentLen = ContentRecordSize * 3;

			// Re-hash content records and compare to first info record's content chunk hash.
			var contentRecsHash = SHA256.HashData ( tmd.AsSpan ( contentOff , contentLen ) );
			var storedContentHash = tmd.AsSpan ( infoOff + 0x04 , 0x20 ).ToArray ();
			Assert.Equal ( contentRecsHash , storedContentHash );

			// Re-hash info records and compare to header's infoRecordHash.
			var infoRecsHash = SHA256.HashData ( tmd.AsSpan ( infoOff , InfoRecordSize * InfoRecordCount ) );
			var storedInfoHash = tmd.AsSpan ( SigBlockSize + 0xA4 , 0x20 ).ToArray ();
			Assert.Equal ( infoRecsHash , storedInfoHash );
		}

		[Fact]
		public void Build_FirstInfoRecord_HasCommandCount ()
		{
			byte [] tmd = TmdBuilder.Build ( SampleInput ( 5 ) );
			int infoOff = SigBlockSize + TmdHeaderSize;
			ushort offsetField = BinaryUtils.ReadU16Be ( tmd.AsSpan ( infoOff + 0x00 , 2 ) );
			ushort countField = BinaryUtils.ReadU16Be ( tmd.AsSpan ( infoOff + 0x02 , 2 ) );
			Assert.Equal ( 0 , offsetField );
			Assert.Equal ( 5 , countField );
		}

		[Fact]
		public void Build_RejectsZeroContents ()
		{
			var input = new TmdBuildInput
			{
				TitleId = 1 ,
				TitleVersion = 0 ,
				TitleType = 0x40 ,
				SaveDataSize = 0 ,
				Contents = Array.Empty<TmdContentEntry> () ,
			};
			Assert.Throws<ArgumentException> ( () => TmdBuilder.Build ( input ) );
		}
	}
}
