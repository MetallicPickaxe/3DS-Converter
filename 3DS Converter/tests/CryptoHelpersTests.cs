using System.Security.Cryptography;

using Xunit;

namespace Tds2Cia.Tests
{
	public class CryptoHelpersTests
	{
		// Critical invariant: the 3DS verifies CIA content by decrypting first and
		// hashing the PLAINTEXT. So our streaming encryptor MUST hash the plaintext
		// input, not the ciphertext output. A regression here means every CIA we
		// produce is unverifiable on real hardware (AM:0xD8E0806D).
		[Fact]
		public void AesCbcEncryptStream_HashesPlaintext_NotCiphertext ()
		{
			var key = Convert.FromHexString ( "0123456789ABCDEF0123456789ABCDEF" );
			var iv = new byte [ 16 ];

			var plain = new byte [ 1024 ];
			new Random ( 0xC1A ).NextBytes ( plain );
			var expectedPlainHash = SHA256.HashData ( plain );

			using var input = new MemoryStream ( plain );
			using var output = new MemoryStream ();
			var hashOut = new byte [ 32 ];

			CryptoHelpers.AesCbcEncryptStream ( key , iv , input , plain.Length , output , hashOut );

			Assert.Equal ( expectedPlainHash , hashOut );

			var ciphertext = output.ToArray ();
			var ciphertextHash = SHA256.HashData ( ciphertext );
			Assert.NotEqual ( ciphertextHash , hashOut ); // sanity: ciphertext hash differs from plaintext hash
		}

		[Fact]
		public void AesCbcEncryptStream_OutputDecryptsBackToPlaintext ()
		{
			var key = Convert.FromHexString ( "0123456789ABCDEF0123456789ABCDEF" );
			var iv = Convert.FromHexString ( "000102030405060708090A0B0C0D0E0F" );

			var plain = new byte [ 2048 ];
			new Random ( 7 ).NextBytes ( plain );

			using var input = new MemoryStream ( plain );
			using var output = new MemoryStream ();
			var hashOut = new byte [ 32 ];
			CryptoHelpers.AesCbcEncryptStream ( key , iv , input , plain.Length , output , hashOut );

			// Decrypt the output and verify it matches the plaintext.
			using var aes = Aes.Create ();
			aes.KeySize = 128;
			aes.Key = key;
			aes.IV = iv;
			aes.Mode = CipherMode.CBC;
			aes.Padding = PaddingMode.None;
			using var dec = aes.CreateDecryptor ();
			var decrypted = dec.TransformFinalBlock ( output.ToArray () , 0 , ( int ) output.Length );

			Assert.Equal ( plain , decrypted );
		}

		[Fact]
		public void StreamCopyHashing_HashesCopiedBytes ()
		{
			var data = new byte [ 3 * 1024 * 1024 + 17 ];
			new Random ( 13 ).NextBytes ( data );

			using var input = new MemoryStream ( data );
			using var output = new MemoryStream ();
			var hashOut = new byte [ 32 ];

			CryptoHelpers.StreamCopyHashing ( input , data.Length , output , hashOut );

			Assert.Equal ( data , output.ToArray () );
			Assert.Equal ( SHA256.HashData ( data ) , hashOut );
		}

		[Fact]
		public void Sha256_OnSpan_MatchesBclHashData ()
		{
			var data = new byte [] { 0x01 , 0x02 , 0x03 , 0x04 , 0x05 };
			Assert.Equal ( SHA256.HashData ( data ) , CryptoHelpers.Sha256 ( data ) );
		}

		[Fact]
		public void AesCbcEncrypt_BlockMatchesBcl ()
		{
			var key = new byte [ 16 ];
			var iv = new byte [ 16 ];
			var pt = Convert.FromHexString ( "00112233445566778899AABBCCDDEEFF" );

			var ours = CryptoHelpers.AesCbcEncrypt ( key , iv , pt );

			using var aes = Aes.Create ();
			aes.KeySize = 128;
			aes.Key = key;
			aes.IV = iv;
			aes.Mode = CipherMode.CBC;
			aes.Padding = PaddingMode.None;
			using var enc = aes.CreateEncryptor ();
			var bcl = enc.TransformFinalBlock ( pt , 0 , pt.Length );

			Assert.Equal ( bcl , ours );
		}
	}
}
