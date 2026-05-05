using System.Text;

using Xunit;

namespace Tds2Cia.Tests
{
	public class CertChainTests
	{
		// Cert sizes pinned to a known-good retail CIA cert chain:
		//   CA cert (RSA-4096-SHA256 sig + RSA-2048 pubk) = 4 + 0x200 + 0x3C + 0x88 + 0x138 = 0x400
		//   XS cert (RSA-2048-SHA256 sig + RSA-2048 pubk) = 4 + 0x100 + 0x3C + 0x88 + 0x138 = 0x300
		//   CP cert (RSA-2048-SHA256 sig + RSA-2048 pubk) = 4 + 0x100 + 0x3C + 0x88 + 0x138 = 0x300
		// Total = 0xA00. CA's pubkey is RSA-2048 even though its signature is RSA-4096
		// (the sig and pubk types are independent fields).
		private const int CaSize = 0x400;
		private const int XsSize = 0x300;
		private const int CpSize = 0x300;
		private const int ChainSize = CaSize + XsSize + CpSize;

		[Fact]
		public void BuildChain_HasExpectedTotalSize ()
		{
			byte [] chain = CertChain.BuildChain ();
			Assert.Equal ( ChainSize , chain.Length );
		}

		[Fact]
		public void BuildChain_CaCert_HasRsa4096Sha256SigType ()
		{
			byte [] chain = CertChain.BuildChain ();
			// First 4 bytes BE = sig type. RSA-4096-SHA256 = 0x00010003.
			uint sigType = BinaryUtils.ReadU32Be ( chain.AsSpan ( 0 , 4 ) );
			Assert.Equal ( 0x00010003u , sigType );
		}

		[Fact]
		public void BuildChain_XsCert_HasRsa2048Sha256SigType ()
		{
			byte [] chain = CertChain.BuildChain ();
			uint sigType = BinaryUtils.ReadU32Be ( chain.AsSpan ( CaSize , 4 ) );
			Assert.Equal ( 0x00010004u , sigType );
		}

		[Fact]
		public void BuildChain_CpCert_HasRsa2048Sha256SigType ()
		{
			byte [] chain = CertChain.BuildChain ();
			uint sigType = BinaryUtils.ReadU32Be ( chain.AsSpan ( CaSize + XsSize , 4 ) );
			Assert.Equal ( 0x00010004u , sigType );
		}

		[Fact]
		public void BuildChain_CaCert_HasCorrectIssuerAndName ()
		{
			byte [] chain = CertChain.BuildChain ();
			// CA cert's header starts at: 4 (sigType) + 0x200 (sig) + 0x3C (sig padding) = 0x240
			int hdrOff = 0x240;
			string issuer = ReadAsciiZ ( chain , hdrOff + 0x00 , 0x40 );
			string name = ReadAsciiZ ( chain , hdrOff + 0x44 , 0x40 );
			Assert.Equal ( "Root" , issuer );
			Assert.Equal ( "CA00000003" , name );
		}

		[Fact]
		public void BuildChain_XsCert_HasCorrectIssuerAndName ()
		{
			byte [] chain = CertChain.BuildChain ();
			// XS header starts at CaSize + 4 + 0x100 + 0x3C = CaSize + 0x140
			int hdrOff = CaSize + 0x140;
			string issuer = ReadAsciiZ ( chain , hdrOff + 0x00 , 0x40 );
			string name = ReadAsciiZ ( chain , hdrOff + 0x44 , 0x40 );
			Assert.Equal ( "Root-CA00000003" , issuer );
			Assert.Equal ( "XS0000000c" , name );
		}

		[Fact]
		public void BuildChain_CpCert_HasCorrectIssuerAndName ()
		{
			byte [] chain = CertChain.BuildChain ();
			int hdrOff = CaSize + XsSize + 0x140;
			string issuer = ReadAsciiZ ( chain , hdrOff + 0x00 , 0x40 );
			string name = ReadAsciiZ ( chain , hdrOff + 0x44 , 0x40 );
			Assert.Equal ( "Root-CA00000003" , issuer );
			Assert.Equal ( "CP0000000b" , name );
		}

		[Fact]
		public void IssuerConstants_MatchTicketAndTmd ()
		{
			Assert.Equal ( $"Root-{CertChain.CaName}-{CertChain.XsName}" , CertChain.TicketIssuer );
			Assert.Equal ( $"Root-{CertChain.CaName}-{CertChain.CpName}" , CertChain.TmdIssuer );
		}

		[Fact]
		public void BuildChain_PubkeyExponentIsRsa65537 ()
		{
			byte [] chain = CertChain.BuildChain ();
			// CA pubk is RSA-2048 (despite the RSA-4096 signature). Exponent sits at
			// sigBlock(0x240) + CertHdr(0x88) + modulus(0x100) within the CA cert.
			int caPubkExpOff = 0x240 + 0x88 + 0x100;
			Assert.Equal ( 0x00010001u , BinaryUtils.ReadU32Be ( chain.AsSpan ( caPubkExpOff , 4 ) ) );

			// XS pubk (RSA-2048): exponent at sigBlock(0x140) + CertHdr(0x88) + modulus(0x100)
			int xsHdr = CaSize + 0x140;
			int xsPubkExpOff = xsHdr + 0x88 + 0x100;
			Assert.Equal ( 0x00010001u , BinaryUtils.ReadU32Be ( chain.AsSpan ( xsPubkExpOff , 4 ) ) );
		}

		private static string ReadAsciiZ ( byte [] data , int offset , int maxLen )
		{
			int end = offset;
			while ( end < offset + maxLen && data [ end ] != 0 )
				end++;
			return Encoding.ASCII.GetString ( data , offset , end - offset );
		}
	}
}
