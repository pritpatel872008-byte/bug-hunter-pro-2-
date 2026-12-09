import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Bug Hunter Pro | Security Operations",
  description: "Professional vulnerability assessment and security monitoring.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
