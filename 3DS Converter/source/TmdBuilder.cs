namespace Tds2Cia
{
	internal sealed class TmdContentEntry
	{
		public required uint Id { get; init; }
		public required ushort Index { get; init; }
		public required ushort Flags { get; init; }      // bit 0 = encrypted
		public required ulong Size { get; init; }
		public required byte [] Sha256 { get; init; }     // 32 bytes
	}

	internal sealed class TmdBuildInput
	{
		public required ulong TitleId { get; init; }
		public required ushort TitleVersion { get; init; }
		public required uint TitleType { get; init; }    // typically 0x40 for CTR
		public required uint SaveDataSize { get; init; } // can be 0
		public required IReadOnlyList<TmdContentEntry> Contents { get; init; }
	}

	internal static class TmdBuilder
	{
		// Layout:
		//   sig         : 0x140 (RSA_2048_SHA256)
		//   header      : 0xC4
		//   infoRecords : 0x24 * 64 = 0x900
		//   contentRecs : 0x30 * N
		private const int SigBlockSize = 0x140;
		private const int TmdHeaderSize = 0xC4;
		private const int InfoRecordSize = 0x24;
		private const int InfoRecordCount = 64;
		private const int ContentRecordSize = 0x30;
		private const uint SigType_Rsa2048_Sha256 = 0x010004;

		public const ushort ContentFlag_Encrypted = 0x0001;
		public const ushort ContentFlag_Optional = 0x4000;

		public static byte [] Build ( TmdBuildInput input )
		{
			int n = input.Contents.Count;
			if ( n == 0 )
				throw new ArgumentException ( "TMD must have at least one content." );

			int total = SigBlockSize + TmdHeaderSize + InfoRecordSize * InfoRecordCount + ContentRecordSize * n;
			var buf = new byte [ total ];

			// ---- Signature ----
			BinaryUtils.WriteU32Be ( buf.AsSpan ( 0 , 4 ) , SigType_Rsa2048_Sha256 );
			// sig data: 0xFF fill matches makerom's "no private key" path
			// (memset(sig->data, 0xFF, 0x100) in tmd.c::SignTMDHeader). All-zero
			// signatures are rejected by retail AM; 0xFF is the recognized
			// "fake-signed" pattern accepted by CFW sig-patches.
			buf.AsSpan ( 4 , 0x100 ).Fill ( 0xFF );
			// sig padding (0x3C bytes) stays zero.

			int hdrOff = SigBlockSize;
			int infoOff = hdrOff + TmdHeaderSize;
			int contentOff = infoOff + InfoRecordSize * InfoRecordCount;

			// ---- Content records (must come first; their hash feeds info records) ----
			for ( int i = 0 ; i < n ; i++ )
			{
				var c = input.Contents [ i ];
				int cOff = contentOff + i * ContentRecordSize;
				BinaryUtils.WriteU32Be ( buf.AsSpan ( cOff + 0x00 , 4 ) , c.Id );
				BinaryUtils.WriteU16Be ( buf.AsSpan ( cOff + 0x04 , 2 ) , c.Index );
				BinaryUtils.WriteU16Be ( buf.AsSpan ( cOff + 0x06 , 2 ) , c.Flags );
				BinaryUtils.WriteU64Be ( buf.AsSpan ( cOff + 0x08 , 8 ) , c.Size );
				if ( c.Sha256.Length != 32 )
					throw new ArgumentException ( $"Content {i} hash must be 32 bytes." );
				c.Sha256.AsSpan ().CopyTo ( buf.AsSpan ( cOff + 0x10 , 0x20 ) );
			}

			// ---- Info records (64 entries, only first one populated, rest zero) ----
			// record[0]: contentIndexOffset=0, commandCount=N, sha256 over all content records
			BinaryUtils.WriteU16Be ( buf.AsSpan ( infoOff + 0x00 , 2 ) , 0 );
			BinaryUtils.WriteU16Be ( buf.AsSpan ( infoOff + 0x02 , 2 ) , ( ushort ) n );
			var contentRecsHash = CryptoHelpers.Sha256 ( buf.AsSpan ( contentOff , ContentRecordSize * n ) );
			contentRecsHash.AsSpan ().CopyTo ( buf.AsSpan ( infoOff + 0x04 , 0x20 ) );

			// ---- TMD header ----
			// issuer[0x40]
			BinaryUtils.WriteAsciiZ ( buf.AsSpan ( hdrOff + 0x00 , 0x40 ) , CertChain.TmdIssuer );
			// formatVersion (1) @ 0x40
			buf [ hdrOff + 0x40 ] = 1;
			// caCrlVersion (1), signerCrlVersion (1), padding0 (1)
			// systemVersion[8] @ 0x44 zero
			// titleID[8] @ 0x4C BE
			BinaryUtils.WriteU64Be ( buf.AsSpan ( hdrOff + 0x4C , 8 ) , input.TitleId );
			// titleType[4] @ 0x54 BE
			BinaryUtils.WriteU32Be ( buf.AsSpan ( hdrOff + 0x54 , 4 ) , input.TitleType );
			// groupID[2] @ 0x58
			// savedataSize[4] @ 0x5A LE  (per makerom: u32_to_u8(LE))
			BinaryUtils.WriteU32Le ( buf.AsSpan ( hdrOff + 0x5A , 4 ) , input.SaveDataSize );
			// privSavedataSize[4] @ 0x5E LE zero
			// padding1[4] @ 0x62
			// twlFlag (1) @ 0x66 zero
			// padding2[0x31] @ 0x67
			// accessRights[4] @ 0x98 BE zero
			// titleVersion[2] @ 0x9C BE
			BinaryUtils.WriteU16Be ( buf.AsSpan ( hdrOff + 0x9C , 2 ) , input.TitleVersion );
			// contentCount[2] @ 0x9E BE
			BinaryUtils.WriteU16Be ( buf.AsSpan ( hdrOff + 0x9E , 2 ) , ( ushort ) n );
			// bootContent[2] @ 0xA0 zero
			// padding3[2] @ 0xA2
			// infoRecordHash[0x20] @ 0xA4
			var infoRecordsHash = CryptoHelpers.Sha256 ( buf.AsSpan ( infoOff , InfoRecordSize * InfoRecordCount ) );
			infoRecordsHash.AsSpan ().CopyTo ( buf.AsSpan ( hdrOff + 0xA4 , 0x20 ) );

			return buf;
		}
	}
}
