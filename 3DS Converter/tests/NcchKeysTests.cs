using Xunit;

namespace Tds2Cia.Tests
{
	public class NcchKeysTests
	{
		[Fact]
		public void KeyX_AreCorrectLength ()
		{
			Assert.Equal ( 16 , NcchKeys.KeyX_0x2C.Length );
			Assert.Equal ( 16 , NcchKeys.KeyX_0x25.Length );
			Assert.Equal ( 16 , NcchKeys.KeyX_0x18.Length );
			Assert.Equal ( 16 , NcchKeys.KeyX_0x1B.Length );
		}

		[Theory]
		[InlineData ( 0x00 , "B98E95CECA3E4D171F76A94DE934C053" )] // KeyX 0x2C (Regular)
		[InlineData ( 0x01 , "CEE7D8AB30C00DAE850EF5E382AC5AF3" )] // KeyX 0x25 (7.0+)
		[InlineData ( 0x0A , "82E9C9BEBFB8BDB875ECC0A07D474374" )] // KeyX 0x18 (Secure3)
		[InlineData ( 0x0B , "45AD04953992C7C893724A9A7BCE6182" )] // KeyX 0x1B (Secure4)
		public void SecondaryKeyXFor_ReturnsExpectedValue ( byte cryptoMethod , string expectedHex )
		{
			var key = NcchKeys.SecondaryKeyXFor ( cryptoMethod );
			Assert.Equal ( Convert.FromHexString ( expectedHex ) , key );
		}

		[Fact]
		public void SecondaryKeyXFor_RejectsUnknown ()
		{
			Assert.Throws<InvalidDataException> ( () => NcchKeys.SecondaryKeyXFor ( 0xFF ) );
		}
	}
}
