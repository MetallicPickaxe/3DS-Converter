namespace Tds2Cia
{
	// 3DS retail NCCH KeyX constants. Same on every retail console -- they are
	// hardcoded in the ARM9 boot ROM (boot9.bin) and have been public for years
	// (cf. makerom/src/pki/prod.h: prod_unfixed_ncch_keyX[]).
	//
	// Each KeyX is XOR-mixed with a per-game KeyY (the first 16 bytes of the NCCH
	// signature) via the standard 3DS key scrambler to form the actual AES key.
	//
	// Selection (NCCH header flags[3] = CONTENT_KEYX):
	//   0x00       -> Regular (KeyX 0x2C, supports all consoles)
	//   0x01       -> 7.0+    (KeyX 0x25, supports 3DS firmware >= 7.0)
	//   0x0A       -> Secure3 (KeyX 0x18, New3DS only, firmware >= 9.3)
	//   0x0B       -> Secure4 (KeyX 0x1B, New3DS only, firmware >= 9.6)
	internal static class NcchKeys
	{
		public static readonly byte [] KeyX_0x2C =
		{
			0xB9, 0x8E, 0x95, 0xCE, 0xCA, 0x3E, 0x4D, 0x17,
			0x1F, 0x76, 0xA9, 0x4D, 0xE9, 0x34, 0xC0, 0x53,
		};

		public static readonly byte [] KeyX_0x25 =
		{
			0xCE, 0xE7, 0xD8, 0xAB, 0x30, 0xC0, 0x0D, 0xAE,
			0x85, 0x0E, 0xF5, 0xE3, 0x82, 0xAC, 0x5A, 0xF3,
		};

		public static readonly byte [] KeyX_0x18 =
		{
			0x82, 0xE9, 0xC9, 0xBE, 0xBF, 0xB8, 0xBD, 0xB8,
			0x75, 0xEC, 0xC0, 0xA0, 0x7D, 0x47, 0x43, 0x74,
		};

		public static readonly byte [] KeyX_0x1B =
		{
			0x45, 0xAD, 0x04, 0x95, 0x39, 0x92, 0xC7, 0xC8,
			0x93, 0x72, 0x4A, 0x9A, 0x7B, 0xCE, 0x61, 0x82,
		};

		// Maps the NCCH header flags[3] crypto-method byte to the secondary KeyX.
		// The primary KeyX is always 0x2C.
		public static byte [] SecondaryKeyXFor ( byte cryptoMethod ) => cryptoMethod switch
		{
			0x00 => KeyX_0x2C,
			0x01 => KeyX_0x25,
			0x0A => KeyX_0x18,
			0x0B => KeyX_0x1B,
			_ => throw new InvalidDataException ( $"Unknown NCCH crypto method 0x{cryptoMethod:X2}" ),
		};
	}
}
