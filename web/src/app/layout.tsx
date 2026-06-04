import type { Metadata } from "next";
export const metadata: Metadata = { title: "Multi-Agent SIEM Dashboard" };
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: "system-ui, sans-serif", padding: "1rem" }}>
        {children}
      </body>
    </html>
  );
}
