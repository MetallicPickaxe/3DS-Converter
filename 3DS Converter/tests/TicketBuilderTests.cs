using System.Security.Cryptography;

using Xunit;

namespace Tds2Cia.Tests
{
	public class TicketBuilderTests
	{
		private const int SigBlockSize = 0x140;
		private const int TicketHeaderSize = 0x164;
		private const int ContentIndexHeaderSize = 0x28;
		private const int ContentIndexSegSize = 0x84;

		private static TicketBuildInput SampleInput ( IReadOnlyList<ushort>? indices = null , bool encryptTitleKey = true ) => new ()
		{
			TitleId = 0x0004000000123456UL ,
			TitleVersion = 0x100 ,
			CommonKeyId = 0 ,
			CommonKey = Convert.FromHexString ( "64C5FD55DD3AD988325BAAEC5243DB98" ) ,
			TitleKey = Convert.FromHexString ( "0123456789ABCDEF0123456789ABCDEF" ) ,
			ContentIndices = indices ?? new ushort [] { 0 } ,
			EncryptTitleKey = encryptTitleKey ,
		};

		[Fact]
		public void Build_SingleContent_HasExpectedSize ()
		{
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			int expected = SigBlockSize + TicketHeaderSize + ContentIndexHeaderSize + ContentIndexSegSize * 1;
			Assert.Equal ( expected , tik.Length );
		}

		[Fact]
		public void Build_HeaderEmbedsTitleIdBigEndian ()
		{
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			// titleId in tik header at offset SigBlockSize + 0x9C, BE u64
			ulong titleId = BinaryUtils.ReadU64Be ( tik.AsSpan ( SigBlockSize + 0x9C , 8 ) );
			Assert.Equal ( 0x0004000000123456UL , titleId );
		}

		[Fact]
		public void Build_HeaderHasCorrectIssuer ()
		{
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			// issuer at hdrOff + 0x00, 0x40 bytes ASCII null-padded
			var issuer = System.Text.Encoding.ASCII.GetString ( tik , SigBlockSize , CertChain.TicketIssuer.Length );
			Assert.Equal ( CertChain.TicketIssuer , issuer );
		}

		[Fact]
		public void Build_HeaderHasFormatVersion1AndCommonKeyId ()
		{
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			Assert.Equal ( 1 , tik [ SigBlockSize + 0x7C ] ); // formatVersion
			Assert.Equal ( 0 , tik [ SigBlockSize + 0xB1 ] ); // keyId (common key index)
			Assert.Equal ( 1 , tik [ SigBlockSize + 0xE1 ] ); // audit byte = 1, matches retail
		}

		[Fact]
		public void Build_HeaderTitleVersionIsBigEndian ()
		{
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			ushort ver = BinaryUtils.ReadU16Be ( tik.AsSpan ( SigBlockSize + 0xA6 , 2 ) );
			Assert.Equal ( 0x100 , ver );
		}

		[Fact]
		public void Build_EncryptedTitleKey_DecryptsBackToOriginal ()
		{
			var input = SampleInput ();
			byte [] tik = TicketBuilder.Build ( input );

			// Pull encrypted title key out of the header (16 bytes at hdr + 0x7F).
			var encTk = tik.AsSpan ( SigBlockSize + 0x7F , 0x10 ).ToArray ();

			// Decrypt with common key + IV = TitleId BE padded to 16 bytes.
			var iv = new byte [ 16 ];
			BinaryUtils.WriteU64Be ( iv.AsSpan ( 0 , 8 ) , input.TitleId );
			using var aes = Aes.Create ();
			aes.KeySize = 128;
			aes.Key = input.CommonKey;
			aes.IV = iv;
			aes.Mode = CipherMode.CBC;
			aes.Padding = PaddingMode.None;
			using var dec = aes.CreateDecryptor ();
			var plain = dec.TransformFinalBlock ( encTk , 0 , encTk.Length );

			Assert.Equal ( input.TitleKey , plain );
		}

		[Fact]
		public void Build_SigType_IsRsa2048Sha256 ()
		{
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			Assert.Equal ( 0x00010004u , BinaryUtils.ReadU32Be ( tik.AsSpan ( 0 , 4 ) ) );
		}

		[Fact]
		public void Build_SigData_IsAllOxFF ()
		{
			// Pinned: real AM rejects all-zero "unsigned" tickets. 0xFF is the
			// recognized fake-sig pattern accepted by Luma's sig-patch.
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			var sigData = tik.AsSpan ( 4 , 0x100 );
			for ( int i = 0 ; i < sigData.Length ; i++ )
				Assert.Equal ( 0xFF , sigData [ i ] );
		}

		[Fact]
		public void Build_EccPubKey_IsAll0xFF ()
		{
			// Pinned: known-good CIAs fill eccPubKey with 0xFF as a fakesig sentinel.
			// All-zero here gets rejected by AM as malformed.
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			var ecc = tik.AsSpan ( SigBlockSize + 0x40 , 0x3C );
			for ( int i = 0 ; i < ecc.Length ; i++ )
				Assert.Equal ( 0xFF , ecc [ i ] );
		}

		[Fact]
		public void Build_TicketId_IsZero ()
		{
			// Matches the convention seen in known-good retail/homebrew CIAs.
			byte [] tik = TicketBuilder.Build ( SampleInput () );
			var tid = tik.AsSpan ( SigBlockSize + 0x90 , 8 );
			for ( int i = 0 ; i < tid.Length ; i++ )
				Assert.Equal ( 0 , tid [ i ] );
		}

		[Fact]
		public void Build_NoEncryptMode_FillsEncryptedTitleKeyWith0xFF ()
		{
			// Pinned: matches the known-good "no-encrypt" homebrew CIA convention,
			// where content flags don't have the Encrypted bit and the ticket's
			// encryptedTitleKey field is a 0xFF sentinel.
			byte [] tik = TicketBuilder.Build ( SampleInput ( encryptTitleKey: false ) );
			var encTk = tik.AsSpan ( SigBlockSize + 0x7F , 0x10 );
			for ( int i = 0 ; i < encTk.Length ; i++ )
				Assert.Equal ( 0xFF , encTk [ i ] );
		}

		[Fact]
		public void Build_RejectsBadKeyLengths ()
		{
			var bad = new TicketBuildInput
			{
				TitleId = 1 ,
				TitleVersion = 0 ,
				CommonKeyId = 0 ,
				CommonKey = new byte [ 15 ] ,
				TitleKey = new byte [ 16 ] ,
				ContentIndices = new ushort [] { 0 } ,
			};
			Assert.Throws<ArgumentException> ( () => TicketBuilder.Build ( bad ) );
		}

		[Fact]
		public void Build_ContentIndexBitmap_IsPermissive0xFF ()
		{
			// Pinned: matches the convention used in retail eShop CIAs and known-good
			// homebrew. The bitmap grants every index in each segment we touch, rather
			// than only the specific indices we have. Empirically this gets installs
			// through where a sparse bitmap can fail.
			byte [] tik = TicketBuilder.Build ( SampleInput ( new ushort [] { 0 , 1 } ) );
			int idxDataOff = SigBlockSize + TicketHeaderSize + ContentIndexHeaderSize;
			var bitmap = tik.AsSpan ( idxDataOff + 4 , 0x80 );
			for ( int i = 0 ; i < bitmap.Length ; i++ )
				Assert.Equal ( 0xFF , bitmap [ i ] );
		}
	}
}
