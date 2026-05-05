namespace Tds2Cia
{
	internal sealed class TicketBuildInput
	{
		public required ulong TitleId { get; init; }
		public required ushort TitleVersion { get; init; }
		public required byte CommonKeyId { get; init; }    // 0 = retail eShop common key
		public required byte [] CommonKey { get; init; }    // 16 bytes
		public required byte [] TitleKey { get; init; }     // 16 bytes (plaintext)
		public required IReadOnlyList<ushort> ContentIndices { get; init; }

		// When true, encryptedTitleKey field = AES-CBC(commonKey, IV=titleId, titleKey).
		// When false, the field is filled with 0xFF (matches known-good no-encrypt CIAs;
		// the system never tries to decrypt it because content flags say not encrypted).
		public bool EncryptTitleKey { get; init; } = true;
	}

	internal static class TicketBuilder
	{
		// Layout (RSA-2048-SHA256 signed):
		//   sig      : 0x140 = 4(type) + 0x100(sig) + 0x3C(pad)
		//   header   : 0x164
		//   idxHdr   : 0x28
		//   idxData  : 0x84 * segNum
		private const int SigBlockSize = 0x140;
		private const int TicketHeaderSize = 0x164;
		private const int ContentIndexHeaderSize = 0x28;
		private const int ContentIndexSegSize = 0x84;
		private const uint SigType_Rsa2048_Sha256 = 0x010004;

		public static byte [] Build ( TicketBuildInput input )
		{
			if ( input.CommonKey.Length != 16 )
				throw new ArgumentException ( "CommonKey must be 16 bytes." );
			if ( input.TitleKey.Length != 16 )
				throw new ArgumentException ( "TitleKey must be 16 bytes." );

			int segNum = ContentIndexSegmentCount ( input.ContentIndices );
			int total = SigBlockSize + TicketHeaderSize + ContentIndexHeaderSize + ContentIndexSegSize * segNum;
			var buf = new byte [ total ];

			// ---- Signature ----
			BinaryUtils.WriteU32Be ( buf.AsSpan ( 0 , 4 ) , SigType_Rsa2048_Sha256 );
			// sig data: 0xFF fill matches makerom's "no private key" path
			// (memset(sig->data, 0xFF, 0x100) in tik.c::SignTicketHeader). All-zero
			// signatures are rejected by retail AM as malformed; 0xFF is the
			// recognized "fake-signed" pattern that CFW sig-patches let through.
			buf.AsSpan ( 4 , 0x100 ).Fill ( 0xFF );
			// sig padding (0x3C bytes) stays zero.

			int hdrOff = SigBlockSize;

			// ---- Ticket header ----
			// issuer[0x40]
			BinaryUtils.WriteAsciiZ ( buf.AsSpan ( hdrOff + 0x00 , 0x40 ) , CertChain.TicketIssuer );
			// eccPubKey[0x3C] = 0xFF fill (fakesig sentinel; matches known-good CIAs).
			buf.AsSpan ( hdrOff + 0x40 , 0x3C ).Fill ( 0xFF );
			// formatVersion (1)
			buf [ hdrOff + 0x7C ] = 1;
			// caCrlVersion (1) zero, signerCrlVersion (1) zero, that's at 0x7D, 0x7E

			// encryptedTitleKey[0x10] @ 0x7F
			if ( input.EncryptTitleKey )
			{
				var iv = new byte [ 16 ];
				BinaryUtils.WriteU64Be ( iv.AsSpan ( 0 , 8 ) , input.TitleId );
				var encTk = CryptoHelpers.AesCbcEncrypt ( input.CommonKey , iv , input.TitleKey );
				encTk.AsSpan ().CopyTo ( buf.AsSpan ( hdrOff + 0x7F , 0x10 ) );
			}
			else
			{
				// Sentinel value used by known-good no-encrypt homebrew CIAs.
				// Content flags also won't have the Encrypted bit, so the system never reads this.
				buf.AsSpan ( hdrOff + 0x7F , 0x10 ).Fill ( 0xFF );
			}

			// padding0 @ 0x8F (1 byte)
			// ticketId[8] @ 0x90 -- left as zero, matching the convention seen in
			// known-good homebrew CIAs (the random pattern from makerom is fine too,
			// but zero is what real eShop CIAs use here).
			// deviceId[4] @ 0x98 zero
			// titleId[8] @ 0x9C
			BinaryUtils.WriteU64Be ( buf.AsSpan ( hdrOff + 0x9C , 8 ) , input.TitleId );
			// padding1[2] @ 0xA4
			// ticketVersion[2] @ 0xA6
			BinaryUtils.WriteU16Be ( buf.AsSpan ( hdrOff + 0xA6 , 2 ) , input.TitleVersion );
			// padding2[8] @ 0xA8
			// licenceType (1) @ 0xB0 = 0 (Permanent)
			buf [ hdrOff + 0xB0 ] = 0;
			// keyId (1) @ 0xB1
			buf [ hdrOff + 0xB1 ] = input.CommonKeyId;
			// propertyMask[2] @ 0xB2
			// customData[0x14] @ 0xB4
			// padding3[0x14] @ 0xC8
			// eshopAccId[4] @ 0xDC
			// padding4 @ 0xE0
			// audit @ 0xE1 = 1 (matches the value seen in known-good retail/homebrew CIAs)
			buf [ hdrOff + 0xE1 ] = 1;
			// padding5[0x42] @ 0xE2
			// limits[0x40] @ 0x124  (last field)

			// ---- Content index header (BE u32 fields) ----
			int idxHdrOff = hdrOff + TicketHeaderSize;
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x00 , 4 ) , 0x00010014 );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x04 , 4 ) , ( uint ) ( ContentIndexHeaderSize + ContentIndexSegSize * segNum ) );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x08 , 4 ) , 0x00000014 );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x0C , 4 ) , 0x00010014 );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x10 , 4 ) , 0x00000000 );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x14 , 4 ) , ( uint ) ContentIndexHeaderSize );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x18 , 4 ) , ( uint ) segNum );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x1C , 4 ) , ( uint ) ContentIndexSegSize );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x20 , 4 ) , ( uint ) ( ContentIndexSegSize * segNum ) );
			BinaryUtils.WriteU32Be ( buf.AsSpan ( idxHdrOff + 0x24 , 4 ) , 0x00030000 );

			// ---- Content index data ----
			// Each segment covers 0x400 indices. We use the "permissive" pattern
			// (whole bitmap = 0xFF) seen in retail eShop CIAs and well-formed homebrew --
			// the ticket grants access to every index in each segment we touch. Matching
			// the actually-present indices precisely (e.g. just bits 0 and 1) is also
			// structurally valid but uncommon, and we hit better install compatibility
			// by following the dominant convention.
			int idxDataOff = idxHdrOff + ContentIndexHeaderSize;
			int j = -1;
			int level = 0;
			foreach ( ushort idx in input.ContentIndices )
			{
				if ( idx >= level )
				{
					level = ( ( idx / 0x400 ) + 1 ) * 0x400;
					j++;
					int segOff = idxDataOff + j * ContentIndexSegSize;
					BinaryUtils.WriteU32Be ( buf.AsSpan ( segOff , 4 ) , ( uint ) ( ( idx / 0x400 ) * 0x400 ) );
					buf.AsSpan ( segOff + 4 , 0x80 ).Fill ( 0xFF );
				}
			}

			return buf;
		}

		private static int ContentIndexSegmentCount ( IReadOnlyList<ushort> indices )
		{
			int num = 0;
			int level = 0;
			foreach ( ushort idx in indices )
			{
				if ( idx >= level )
				{
					level = ( ( idx / 0x400 ) + 1 ) * 0x400;
					num++;
				}
			}
			return Math.Max ( num , 1 );
		}
	}
}
