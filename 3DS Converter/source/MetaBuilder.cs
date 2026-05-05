namespace Tds2Cia
{
	// Builds the optional CIA Meta region that the HOME Menu uses to display title
	// icon/banner and to register dependency / core-version metadata at install time.
	//
	// Layout (per makerom cia.h::cia_metadata):
	//   0x000  dependencyList[0x180]  (48 x 8-byte title IDs from ExHeader.SCI)
	//   0x180  padding[0x180]         (zero)
	//   0x300  coreVersion[4]         (from ExHeader.ARM11SystemLocalCapabilities)
	//   0x304  padding[0xfc]          (zero)
	//   0x400  icon[*]                (variable, exact size from ExeFs entry -- typically 0x36C0 SMDH)
	//
	// Only built when both ExHeader and ExeFs/icon are available (CXIs that we
	// successfully decrypted). Returns null otherwise -> CIA gets no Meta section,
	// which still installs but HOME Menu may fall back to NCCH-derived defaults.
	internal static class MetaBuilder
	{
		public const int FixedSize = 0x400;

		public static byte []? Build ( DecryptedNcch ncch )
		{
			return BuildInternal ( ncch.IsCfa , ncch.DependencyList , ncch.CoreVersion , ncch.IconBytes );
		}

		public static byte []? Build ( StreamingNcchInfo ncch )
		{
			return BuildInternal ( ncch.IsCfa , ncch.DependencyList , ncch.CoreVersion , ncch.IconBytes );
		}

		private static byte []? BuildInternal ( bool isCfa , byte []? deps , byte []? coreVer , byte []? icon )
		{
			if ( isCfa )
				return null;
			if ( deps is null || coreVer is null || icon is null )
				return null;

			if ( deps.Length != 0x180 )
				throw new InvalidDataException ( $"DependencyList must be 0x180 bytes, got 0x{deps.Length:X}." );
			if ( coreVer.Length != 4 )
				throw new InvalidDataException ( $"CoreVersion must be 4 bytes, got {coreVer.Length}." );

			var meta = new byte [ FixedSize + icon.Length ];
			deps.AsSpan ().CopyTo ( meta.AsSpan ( 0x000 , 0x180 ) );
			coreVer.AsSpan ().CopyTo ( meta.AsSpan ( 0x300 , 4 ) );
			icon.AsSpan ().CopyTo ( meta.AsSpan ( FixedSize ) );
			return meta;
		}
	}
}
