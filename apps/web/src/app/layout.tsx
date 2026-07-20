import type { Metadata } from "next";
import { Inter } from "next/font/google";
import { Providers } from "@/components/providers";
import { themeInitScript } from "@/components/theme";
import "./globals.css";

const inter = Inter({
	subsets: ["latin"],
	variable: "--font-inter",
	display: "swap",
});

export const metadata: Metadata = {
	metadataBase: new URL(
		process.env.NEXT_PUBLIC_SITE_URL ?? "https://github.com/shabirkhan-dev/redcore",
	),
	title: {
		default: "RedCore",
		template: "%s | RedCore",
	},
	description:
		"Evidence-first cybersecurity operations platform with Blade CLI, versioned lab contracts, and operator apps on Bun + Turborepo.",
	keywords: [
		"RedCore",
		"Blade",
		"cybersecurity",
		"pentest",
		"red team",
		"devsecops",
		"lab automation",
		"signed evidence",
	],
	applicationName: "RedCore",
	creator: "RedCore",
	openGraph: {
		type: "website",
		locale: "en_US",
		siteName: "RedCore",
		title: "RedCore + Blade",
		description:
			"Contract-first cybersecurity ops: Blade CLI, Bladefile and LabSpec schemas, future RedCore operator UI.",
	},
	twitter: {
		card: "summary_large_image",
		title: "RedCore + Blade",
		description:
			"Evidence-first cybersecurity ops platform with Blade CLI and versioned lab contracts.",
	},
	robots: {
		index: true,
		follow: true,
	},
};

export default function RootLayout({
	children,
}: Readonly<{
	children: React.ReactNode;
}>) {
	return (
		<html lang="en" className={inter.variable} suppressHydrationWarning>
			<head>
				{/* biome-ignore lint/security/noDangerouslySetInnerHtml: static FOUC bootstrap, not user input */}
				<script dangerouslySetInnerHTML={{ __html: themeInitScript }} />
			</head>
			<body className="font-sans antialiased" suppressHydrationWarning>
				<Providers>{children}</Providers>
			</body>
		</html>
	);
}
