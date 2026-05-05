using Xunit;

namespace Tds2Cia.Tests
{
	public class NcchDecryptorTests
	{
		private static byte [] BuildMinimalEncryptedNcch ( byte cryptoMethod , ulong titleId , byte [] body )
		{
			// Build a 0x200 NCCH header with valid magic, titleId, exhdrSize=0,
			// exefs/romfs sizes = 0 (CFA shape), then append `body` as-if it were
			// RomFs data, encrypted with the secondary key + RomFs counter.
			var part = new byte [ 0x200 + body.Length ];
			// Random signature bytes (acts as KeyY).
			new Random ( 0xBEEF ).NextBytes ( part.AsSpan ( 0 , 0x100 ).ToArray () );
			// (We'll just leave the first 16 bytes as a fixed value so KeyY is deterministic.)
			var keyY = new byte [ 16 ] {
				0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
				0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
			};
			keyY.CopyTo ( part , 0 );

			// NCCH magic
			part [ 0x100 ] = ( byte ) 'N';
			part [ 0x101 ] = ( byte ) 'C';
			part [ 0x102 ] = ( byte ) 'C';
			part [ 0x103 ] = ( byte ) 'H';
			// titleId LE
			BinaryUtils.WriteU64Le ( part.AsSpan ( 0x108 , 8 ) , titleId );
			// flags
			part [ 0x188 + 3 ] = cryptoMethod;     // CONTENT_KEYX
			part [ 0x188 + 6 ] = 0;                // BLOCK_SIZE => 0x200
			part [ 0x188 + 7 ] = 0;                // OTHER_FLAG => encrypted

			// RomFs at 1 unit (offset 0x200), size = body.Length / 0x200 units (must be 0x200-aligned).
			if ( ( body.Length & 0x1FF ) != 0 )
				throw new ArgumentException ( "Body must be 0x200-aligned for this fixture." );
			BinaryUtils.WriteU32Le ( part.AsSpan ( 0x1B0 , 4 ) , 1 );  // romfsOffset (units)
			BinaryUtils.WriteU32Le ( part.AsSpan ( 0x1B4 , 4 ) , ( uint ) ( body.Length / 0x200 ) );  // romfsSize (units)

			// Encrypt body with secondary key (per cryptoMethod) + RomFs counter.
			var secondaryKey = KeyScrambler.Derive ( NcchKeys.SecondaryKeyXFor ( cryptoMethod ) , keyY );
			var ctr = new byte [ 16 ];
			BinaryUtils.WriteU64Be ( ctr.AsSpan ( 0 , 8 ) , titleId );
			ctr [ 8 ] = 3; // RomFs region
			body.CopyTo ( part , 0x200 );
			AesCtr.CryptInPlace ( secondaryKey , ctr , part , 0x200 , body.Length );
			return part;
		}

		[Fact]
		public void DecryptInPlace_RestoresPlaintextAndSetsNoCryptoFlag ()
		{
			// Synthesize: encrypted CFA-shape NCCH with a known RomFs body, decrypt, verify recovery.
			var plain = new byte [ 0x400 ];
			new Random ( 7 ).NextBytes ( plain );

			var encrypted = BuildMinimalEncryptedNcch ( cryptoMethod: 0x00 , titleId: 0x000400000ABCDEFFUL , body: plain );

			// Sanity: encrypted body should not equal plaintext.
			Assert.NotEqual ( plain , encrypted.AsSpan ( 0x200 , plain.Length ).ToArray () );
			Assert.Equal ( 0x00 , encrypted [ 0x188 + 7 ] );  // OTHER_FLAG: not yet NoCrypto

			NcchDecryptor.DecryptInPlace ( encrypted , verbose: false );

			// RomFs body now matches plaintext.
			Assert.Equal ( plain , encrypted.AsSpan ( 0x200 , plain.Length ).ToArray () );
			// NoCrypto flag now set; KeyX flag cleared.
			Assert.Equal ( 0x04 , encrypted [ 0x188 + 7 ] & 0x04 );
			Assert.Equal ( 0x00 , encrypted [ 0x188 + 3 ] );
		}

		[Fact]
		public void DecryptInPlace_AlreadyDecrypted_NoOp ()
		{
			var plain = new byte [ 0x200 ];
			new Random ( 0 ).NextBytes ( plain );
			var encrypted = BuildMinimalEncryptedNcch ( 0x00 , 0x0004000000123456UL , plain );

			// Run once: decrypt.
			NcchDecryptor.DecryptInPlace ( encrypted , verbose: false );
			var snapshot = ( byte [] ) encrypted.Clone ();

			// Run again: should be a no-op (already has NoCrypto flag).
			NcchDecryptor.DecryptInPlace ( encrypted , verbose: false );
			Assert.Equal ( snapshot , encrypted );
		}

		[Fact]
		public void DecryptInPlace_RejectsNonNcch ()
		{
			var bogus = new byte [ 0x200 ];
			Assert.Throws<InvalidDataException> ( () => NcchDecryptor.DecryptInPlace ( bogus , verbose: false ) );
		}

		[Theory]
		[InlineData ( ( byte ) 0x01 )]  // KeyX 0x25
		[InlineData ( ( byte ) 0x0A )]  // KeyX 0x18
		[InlineData ( ( byte ) 0x0B )]  // KeyX 0x1B
		public void DecryptInPlace_HandlesAllCryptoMethods ( byte method )
		{
			var plain = new byte [ 0x200 ];
			new Random ( ( int ) method ).NextBytes ( plain );
			var encrypted = BuildMinimalEncryptedNcch ( method , 0x0004000000ABCDEFUL , plain );
			NcchDecryptor.DecryptInPlace ( encrypted , verbose: false );
			Assert.Equal ( plain , encrypted.AsSpan ( 0x200 , plain.Length ).ToArray () );
		}
	}
}
