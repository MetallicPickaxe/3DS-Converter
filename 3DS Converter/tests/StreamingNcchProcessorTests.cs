using System.Security.Cryptography;

using Xunit;

namespace Tds2Cia.Tests
{
	public class StreamingNcchProcessorTests
	{
		// Build a minimal CFA-shape encrypted NCCH (header + RomFs only) that the
		// streaming processor can chew through. Same shape used by NcchDecryptor
		// tests, but exercised end-to-end via Stream APIs instead of byte[] mutation.
		private static byte [] BuildMinimalEncryptedCfa ( byte cryptoMethod , ulong titleId , byte [] body )
		{
			var part = new byte [ 0x200 + body.Length ];
			var keyY = new byte [ 16 ] {
				0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
				0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
			};
			keyY.CopyTo ( part , 0 );
			part [ 0x100 ] = ( byte ) 'N';
			part [ 0x101 ] = ( byte ) 'C';
			part [ 0x102 ] = ( byte ) 'C';
			part [ 0x103 ] = ( byte ) 'H';
			BinaryUtils.WriteU64Le ( part.AsSpan ( 0x108 , 8 ) , titleId );
			BinaryUtils.WriteU64Le ( part.AsSpan ( 0x118 , 8 ) , titleId );  // programId
																			 // CFA: ContentType bit 0 set
			part [ 0x188 + 5 ] = 0x01;
			part [ 0x188 + 3 ] = cryptoMethod;
			part [ 0x188 + 6 ] = 0;
			part [ 0x188 + 7 ] = 0;

			if ( ( body.Length & 0x1FF ) != 0 )
				throw new ArgumentException ( "Body must be 0x200-aligned." );
			BinaryUtils.WriteU32Le ( part.AsSpan ( 0x1B0 , 4 ) , 1 );  // romfsOffset (units)
			BinaryUtils.WriteU32Le ( part.AsSpan ( 0x1B4 , 4 ) , ( uint ) ( body.Length / 0x200 ) );

			var secKey = KeyScrambler.Derive ( NcchKeys.SecondaryKeyXFor ( cryptoMethod ) , keyY );
			var ctr = new byte [ 16 ];
			BinaryUtils.WriteU64Be ( ctr.AsSpan ( 0 , 8 ) , titleId );
			ctr [ 8 ] = 3; // RomFs region
			body.CopyTo ( part , 0x200 );
			AesCtr.CryptInPlace ( secKey , ctr , part , 0x200 , body.Length );
			return part;
		}

		[Fact]
		public void Process_RoundTripsSmallEncryptedCfa ()
		{
			var plain = new byte [ 0x800 ];
			new Random ( 42 ).NextBytes ( plain );
			var part = BuildMinimalEncryptedCfa ( 0x00 , 0x000400000ABCDEFFUL , plain );

			using var input = new MemoryStream ( part );
			using var output = new MemoryStream ();
			var info = StreamingNcchProcessor.Process ( input , 0 , part.Length , output , seedDb: null , verbose: false );

			var produced = output.ToArray ();
			Assert.Equal ( part.Length , produced.Length );
			// The body, post-decrypt, should match the plaintext we started from.
			Assert.Equal ( plain , produced.AsSpan ( 0x200 , plain.Length ).ToArray () );
			// NoCrypto bit set in the produced NCCH header.
			Assert.Equal ( 0x04 , produced [ 0x188 + 7 ] & 0x04 );
			// KeyX flag cleared.
			Assert.Equal ( 0 , produced [ 0x188 + 3 ] );
			// Hash matches what we just wrote.
			Assert.Equal ( SHA256.HashData ( produced ) , info.ContentSha256 );
			Assert.True ( info.IsCfa );
		}

		[Fact]
		public void Process_ConstantMemory_OverLargeRomFs ()
		{
			// 32 MiB body. Streaming should not allocate a 32 MiB byte[] for the whole
			// partition -- it works in 4 MiB chunks. Smoke test that output round-trips.
			var plain = new byte [ 32 << 20 ];
			new Random ( 7 ).NextBytes ( plain );
			var part = BuildMinimalEncryptedCfa ( 0x01 , 0x0004000000123456UL , plain );

			using var input = new MemoryStream ( part );
			using var output = new MemoryStream ();
			var info = StreamingNcchProcessor.Process ( input , 0 , part.Length , output , seedDb: null , verbose: false );

			Assert.Equal ( part.Length , output.Length );
			var producedBody = output.ToArray ().AsSpan ( 0x200 , plain.Length ).ToArray ();
			Assert.Equal ( plain , producedBody );
		}

		[Fact]
		public void Process_AlreadyDecrypted_NoOp_ButStillEmitsBytesAndPatchesFlags ()
		{
			// Pre-decrypted NCCH (NoCrypto bit set on input). Streaming should pass content through
			// verbatim (it already has the bytes), but still recompute exhdrHash etc. -- and
			// critically, never run AES-CTR with garbage keys.
			var plain = new byte [ 0x400 ];
			new Random ( 0 ).NextBytes ( plain );
			var part = BuildMinimalEncryptedCfa ( 0x00 , 0x0004000000123456UL , plain );
			// First decrypt to make it a "no-crypto" partition
			using ( var inA = new MemoryStream ( part ) )
			using ( var outA = new MemoryStream () )
			{
				StreamingNcchProcessor.Process ( inA , 0 , part.Length , outA , seedDb: null , verbose: false );
				part = outA.ToArray ();
			}

			// Now run again on the no-crypto partition -- should be idempotent on payload
			using var input = new MemoryStream ( part );
			using var output = new MemoryStream ();
			StreamingNcchProcessor.Process ( input , 0 , part.Length , output , seedDb: null , verbose: false );
			Assert.Equal ( part , output.ToArray () );
		}

		[Fact]
		public void Process_RejectsBogusInput ()
		{
			var bogus = new byte [ 0x200 ];
			using var input = new MemoryStream ( bogus );
			using var output = new MemoryStream ();
			Assert.Throws<InvalidDataException> ( () =>
				StreamingNcchProcessor.Process ( input , 0 , bogus.Length , output , seedDb: null , verbose: false ) );
		}

		[Fact]
		public void Process_HashMatchesProducedBytes ()
		{
			var plain = new byte [ 0x600 ];
			new Random ( 99 ).NextBytes ( plain );
			var part = BuildMinimalEncryptedCfa ( 0x0A , 0x0004000000ABCDEFUL , plain );

			using var input = new MemoryStream ( part );
			using var output = new MemoryStream ();
			var info = StreamingNcchProcessor.Process ( input , 0 , part.Length , output , seedDb: null , verbose: false );

			// The reported SHA-256 must match a fresh hash of whatever we wrote.
			Assert.Equal ( SHA256.HashData ( output.ToArray () ) , info.ContentSha256 );
		}
	}
}
