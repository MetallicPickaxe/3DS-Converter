using System.Security.Cryptography;

namespace Tds2Cia
{
	// AES-128-CTR streaming, in-place. Implemented over AES-ECB because .NET's
	// CipherMode does not expose CTR directly. Used for NCCH region decryption.
	internal static class AesCtr
	{
		private const int BlockSize = 16;

		// Decrypts/encrypts `length` bytes starting at `data[offset]`, in place.
		// `initialCounter` is the 16-byte counter for byte 0; it will be incremented
		// as needed but `initialCounter` itself is not mutated (caller's copy preserved).
		public static void CryptInPlace ( ReadOnlySpan<byte> key , ReadOnlySpan<byte> initialCounter , byte [] data , int offset , int length )
		{
			if ( key.Length != 16 )
				throw new ArgumentException ( "AES-128 key must be 16 bytes." );
			if ( initialCounter.Length != 16 )
				throw new ArgumentException ( "Counter must be 16 bytes." );
			if ( length == 0 )
				return;

			using var aes = Aes.Create ();
			aes.KeySize = 128;
			aes.Key = key.ToArray ();
			aes.Mode = CipherMode.ECB;
			aes.Padding = PaddingMode.None;
			using var enc = aes.CreateEncryptor ();

			// Generate keystream in 1 MB chunks (65536 counter blocks at a time)
			// and XOR with input. ECB on a contiguous counter buffer lets the BCL's
			// AES-NI path run at full speed (~1+ GB/s on modern CPUs).
			const int ChunkBlocks = 1 << 16; // 64K * 16 B = 1 MB
			var counters = new byte [ ChunkBlocks * BlockSize ];
			var keystream = new byte [ ChunkBlocks * BlockSize ];

			var ctr = new byte [ BlockSize ];
			initialCounter.CopyTo ( ctr );

			int remaining = length;
			int pos = offset;
			while ( remaining > 0 )
			{
				int wantBytes = Math.Min ( remaining , counters.Length );
				int wantBlocks = ( wantBytes + BlockSize - 1 ) / BlockSize;

				// Fill counter buffer with sequential counter values.
				for ( int i = 0 ; i < wantBlocks ; i++ )
				{
					Buffer.BlockCopy ( ctr , 0 , counters , i * BlockSize , BlockSize );
					IncrementCounter ( ctr );
				}

				int encBytes = wantBlocks * BlockSize;
				int written = enc.TransformBlock ( counters , 0 , encBytes , keystream , 0 );

				int xorBytes = Math.Min ( wantBytes , written );
				for ( int i = 0 ; i < xorBytes ; i++ )
					data [ pos + i ] ^= keystream [ i ];

				pos += xorBytes;
				remaining -= xorBytes;
			}
		}

		// Big-endian 128-bit increment by 1.
		private static void IncrementCounter ( byte [] ctr )
		{
			for ( int i = 15 ; i >= 0 ; i-- )
				if ( ++ctr [ i ] != 0 )
					return;
		}

		// Adds `blockOffset` (number of 16-byte blocks) to the counter, big-endian.
		public static void AddBlockOffset ( Span<byte> ctr , ulong blockOffset )
		{
			if ( ctr.Length != 16 )
				throw new ArgumentException ();
			for ( int i = 15 ; i >= 0 && blockOffset != 0 ; i-- )
			{
				ulong sum = ( ulong ) ctr [ i ] + ( blockOffset & 0xFF );
				ctr [ i ] = ( byte ) sum;
				blockOffset = ( blockOffset >> 8 ) + ( sum >> 8 );
			}
		}
	}
}
