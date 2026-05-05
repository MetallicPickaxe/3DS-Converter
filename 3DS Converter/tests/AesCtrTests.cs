using System.Security.Cryptography;

using Xunit;

namespace Tds2Cia.Tests
{
	public class AesCtrTests
	{
		[Fact]
		public void CryptInPlace_RoundTrips_OnSelf ()
		{
			var key = Convert.FromHexString ( "000102030405060708090A0B0C0D0E0F" );
			var ctr = Convert.FromHexString ( "F0E0D0C0B0A0908070605040302010FF" );
			var plain = new byte [ 1024 ];
			new Random ( 0xC11 ).NextBytes ( plain );

			var data = ( byte [] ) plain.Clone ();
			AesCtr.CryptInPlace ( key , ctr , data , 0 , data.Length );
			Assert.NotEqual ( plain , data ); // ciphertext differs from plaintext
			AesCtr.CryptInPlace ( key , ctr , data , 0 , data.Length );
			Assert.Equal ( plain , data ); // CTR is symmetric: same operation decrypts
		}

		[Fact]
		public void CryptInPlace_MatchesEcbXorReference ()
		{
			// For a single 16-byte block, AES-CTR(plain) == AES-ECB(counter) ^ plain.
			var key = new byte [ 16 ];
			var ctr = new byte [ 16 ];
			ctr [ 15 ] = 0x42;
			var plain = Convert.FromHexString ( "00112233445566778899AABBCCDDEEFF" );

			var ours = ( byte [] ) plain.Clone ();
			AesCtr.CryptInPlace ( key , ctr , ours , 0 , ours.Length );

			using var aes = Aes.Create ();
			aes.KeySize = 128;
			aes.Key = key;
			aes.Mode = CipherMode.ECB;
			aes.Padding = PaddingMode.None;
			using var enc = aes.CreateEncryptor ();
			var keystream = enc.TransformFinalBlock ( ctr , 0 , 16 );
			var expected = new byte [ 16 ];
			for ( int i = 0 ; i < 16 ; i++ )
				expected [ i ] = ( byte ) ( plain [ i ] ^ keystream [ i ] );

			Assert.Equal ( expected , ours );
		}

		[Theory]
		[InlineData ( 16 )]
		[InlineData ( 32 )]
		[InlineData ( 1024 )]
		[InlineData ( 1024 * 1024 )]
		[InlineData ( 1024 * 1024 + 17 )]  // unaligned tail; algorithm handles partial block
		public void CryptInPlace_VariousSizes_RoundTrip ( int size )
		{
			var key = Convert.FromHexString ( "FEEDFACEDEADBEEFFEEDFACEDEADBEEF" );
			var ctr = new byte [ 16 ];
			new Random ( size ).NextBytes ( ctr );
			var orig = new byte [ size ];
			new Random ( size + 1 ).NextBytes ( orig );

			var data = ( byte [] ) orig.Clone ();
			AesCtr.CryptInPlace ( key , ctr , data , 0 , size );
			AesCtr.CryptInPlace ( key , ctr , data , 0 , size );
			Assert.Equal ( orig , data );
		}

		[Fact]
		public void CryptInPlace_OffsetWithinBuffer ()
		{
			// Make sure the offset arg actually shifts where decryption happens.
			var key = new byte [ 16 ];
			var ctr = new byte [ 16 ];
			var data = new byte [ 64 ];
			new Random ( 0 ).NextBytes ( data );
			var snapshot_lower = data.AsSpan ( 0 , 16 ).ToArray ();

			AesCtr.CryptInPlace ( key , ctr , data , 16 , 32 );

			// Bytes outside [16, 48) should be untouched.
			Assert.Equal ( snapshot_lower , data.AsSpan ( 0 , 16 ).ToArray () );
		}

		[Fact]
		public void AddBlockOffset_AdvancesCounterCorrectly ()
		{
			var ctr = new byte [ 16 ];
			AesCtr.AddBlockOffset ( ctr , 0x12345678UL );
			// 0x12345678 in BE bytes 12..15: 12 34 56 78
			Assert.Equal ( 0x00 , ctr [ 11 ] );
			Assert.Equal ( 0x12 , ctr [ 12 ] );
			Assert.Equal ( 0x34 , ctr [ 13 ] );
			Assert.Equal ( 0x56 , ctr [ 14 ] );
			Assert.Equal ( 0x78 , ctr [ 15 ] );
		}

		[Fact]
		public void AddBlockOffset_HandlesCarry ()
		{
			var ctr = new byte [ 16 ];
			ctr [ 15 ] = 0xFF;
			AesCtr.AddBlockOffset ( ctr , 1 );
			Assert.Equal ( 0x01 , ctr [ 14 ] );
			Assert.Equal ( 0x00 , ctr [ 15 ] );
		}

		[Fact]
		public void CryptInPlace_AppliedTwiceWithOffsetCounter_EquivalentToOnceWithFullCounter ()
		{
			// Encrypting first block, then second block with counter advanced by 1,
			// should equal encrypting both blocks at once.
			var key = Convert.FromHexString ( "0123456789ABCDEF0123456789ABCDEF" );
			var ctr0 = new byte [ 16 ];
			new Random ( 99 ).NextBytes ( ctr0 );
			var data = new byte [ 32 ];
			new Random ( 100 ).NextBytes ( data );

			var oneShot = ( byte [] ) data.Clone ();
			AesCtr.CryptInPlace ( key , ctr0 , oneShot , 0 , 32 );

			var twoShot = ( byte [] ) data.Clone ();
			AesCtr.CryptInPlace ( key , ctr0 , twoShot , 0 , 16 );
			var ctr1 = ( byte [] ) ctr0.Clone ();
			AesCtr.AddBlockOffset ( ctr1 , 1 );
			AesCtr.CryptInPlace ( key , ctr1 , twoShot , 16 , 16 );

			Assert.Equal ( oneShot , twoShot );
		}
	}
}
