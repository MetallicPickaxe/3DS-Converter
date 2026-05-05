using System.Security.Cryptography;

namespace Tds2Cia
{
	internal static class CryptoHelpers
	{
		public static byte [] Sha256 ( ReadOnlySpan<byte> data )
		{
			return SHA256.HashData ( data );
		}

		public static void Sha256 ( Stream input , long length , Span<byte> hashOut )
		{
			using var sha = SHA256.Create ();
			var buffer = new byte [ 1 << 20 ];
			long remaining = length;
			while ( remaining > 0 )
			{
				int want = ( int ) Math.Min ( buffer.Length , remaining );
				int read = input.Read ( buffer , 0 , want );
				if ( read <= 0 )
					throw new EndOfStreamException ( "Unexpected end of stream while hashing." );
				sha.TransformBlock ( buffer , 0 , read , null , 0 );
				remaining -= read;
			}
			sha.TransformFinalBlock ( Array.Empty<byte> () , 0 , 0 );
			sha.Hash!.AsSpan ().CopyTo ( hashOut );
		}

		public static byte [] AesCbcEncrypt ( ReadOnlySpan<byte> key , ReadOnlySpan<byte> iv , ReadOnlySpan<byte> data )
		{
			using var aes = Aes.Create ();
			aes.KeySize = 128;
			aes.Key = key.ToArray ();
			aes.IV = iv.ToArray ();
			aes.Mode = CipherMode.CBC;
			aes.Padding = PaddingMode.None;
			using var enc = aes.CreateEncryptor ();
			return enc.TransformFinalBlock ( data.ToArray () , 0 , data.Length );
		}

		// Streams plaintext through AES-CBC into `output` while hashing the PLAINTEXT
		// (not the ciphertext). The 3DS firmware verifies content by decrypting first
		// and hashing the plaintext, so the TMD hash must be over plaintext to match.
		public static void AesCbcEncryptStream ( byte [] key , byte [] iv , Stream input , long length , Stream output , Span<byte> hashOut )
		{
			using var aes = Aes.Create ();
			aes.KeySize = 128;
			aes.Key = key;
			aes.IV = iv;
			aes.Mode = CipherMode.CBC;
			aes.Padding = PaddingMode.None;

			using var sha = SHA256.Create ();
			using var enc = aes.CreateEncryptor ();

			var inBuf = new byte [ 1 << 20 ];
			var outBuf = new byte [ inBuf.Length ];

			long remaining = length;
			while ( remaining > 0 )
			{
				int want = ( int ) Math.Min ( inBuf.Length , remaining );
				int read = input.Read ( inBuf , 0 , want );
				if ( read <= 0 )
					throw new EndOfStreamException ( "Unexpected end of stream while encrypting." );
				if ( ( read & 0xF ) != 0 )
					throw new InvalidOperationException ( "AES-CBC chunk must be 16-byte aligned." );

				// Hash the plaintext input first, then encrypt to ciphertext for output.
				sha.TransformBlock ( inBuf , 0 , read , null , 0 );
				int written = enc.TransformBlock ( inBuf , 0 , read , outBuf , 0 );
				output.Write ( outBuf , 0 , written );

				remaining -= read;
			}

			// No tail expected (we require 16-byte alignment), but flush the cipher.
			var tail = enc.TransformFinalBlock ( Array.Empty<byte> () , 0 , 0 );
			if ( tail.Length > 0 )
				output.Write ( tail , 0 , tail.Length );

			sha.TransformFinalBlock ( Array.Empty<byte> () , 0 , 0 );
			sha.Hash!.AsSpan ().CopyTo ( hashOut );
		}

		public static void StreamCopyHashing ( Stream input , long length , Stream output , Span<byte> hashOut )
		{
			using var sha = SHA256.Create ();
			var buffer = new byte [ 1 << 20 ];
			long remaining = length;
			while ( remaining > 0 )
			{
				int want = ( int ) Math.Min ( buffer.Length , remaining );
				int read = input.Read ( buffer , 0 , want );
				if ( read <= 0 )
					throw new EndOfStreamException ( "Unexpected end of stream while copying." );
				output.Write ( buffer , 0 , read );
				sha.TransformBlock ( buffer , 0 , read , null , 0 );
				remaining -= read;
			}
			sha.TransformFinalBlock ( Array.Empty<byte> () , 0 , 0 );
			sha.Hash!.AsSpan ().CopyTo ( hashOut );
		}

		public static byte [] RandomBytes ( int length )
		{
			var b = new byte [ length ];
			RandomNumberGenerator.Fill ( b );
			return b;
		}
	}
}
