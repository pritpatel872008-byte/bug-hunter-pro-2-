import { NextRequest, NextResponse } from "next/server";
import { requireUser } from "@/lib/supabase/require-user";
import net from "node:net";
import dns from "node:dns/promises";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const PORTS = [
  { port: 21, service: "FTP" }, { port: 22, service: "SSH" },
  { port: 25, service: "SMTP" }, { port: 53, service: "DNS" },
  { port: 80, service: "HTTP" }, { port: 110, service: "POP3" },
  { port: 143, service: "IMAP" }, { port: 443, service: "HTTPS" },
  { port: 445, service: "SMB" }, { port: 465, service: "SMTPS" },
  { port: 587, service: "Submission" }, { port: 993, service: "IMAPS" },
  { port: 995, service: "POP3S" }, { port: 1433, service: "MSSQL" },
  { port: 1521, service: "Oracle DB" }, { port: 3306, service: "MySQL" },
  { port: 3389, service: "RDP" }, { port: 5432, service: "PostgreSQL" },
  { port: 5900, service: "VNC" }, { port: 6379, service: "Redis" },
  { port: 8080, service: "HTTP alternate" }, { port: 8443, service: "HTTPS alternate" },
  { port: 9200, service: "Elasticsearch" }, { port: 27017, service: "MongoDB" }
] as const;

function isPublicAddress(ip: string) {
  if (net.isIPv4(ip)) {
    const p = ip.split(".").map(Number);
    return !(p[0] === 10 || p[0] === 127 || p[0] === 0 ||
      (p[0] === 169 && p[1] === 254) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) || p[0] >= 224);
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    return v === "::1" ? false : !(v.startsWith("fc") || v.startsWith("fd") ||
      v.startsWith("fe8") || v.startsWith("fe9") || v.startsWith("fea") ||
      v.startsWith("feb") || v === "::");
  }
  return false;
}

function probe(host: string, port: number): Promise<boolean> {
  return new Promise(resolve => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (open: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(900);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false));
    socket.once("error", () => finish(false));
    socket.connect(port, host);
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireUser();
  if (auth.response) return auth.response;
  try {
    const body = await req.json();
    const raw = typeof body?.host === "string" ? body.host.trim() : "";
    if (body?.authorized !== true) {
      return NextResponse.json({ error: "Confirm that you are authorized to assess this host." }, { status: 403 });
    }
    if (!raw || raw.length > 253 || raw.includes("/") || raw.includes("@") || raw.includes(":")) {
      return NextResponse.json({ error: "Enter a hostname only, such as example.com." }, { status: 400 });
    }
    const host = raw.replace(/^https?:\/\//i, "").replace(/\.$/, "").toLowerCase();
    if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) {
      return NextResponse.json({ error: "A valid public DNS hostname is required." }, { status: 400 });
    }
    const records = await dns.lookup(host, { all: true, verbatim: true });
    if (!records.length || records.some(record => !isPublicAddress(record.address))) {
      return NextResponse.json({ error: "The hostname resolves to a non-public or restricted address and cannot be scanned." }, { status: 400 });
    }
    const address = records[0].address;
    const results: { port: number; service: string; state: "open" | "closed_or_filtered" }[] = [];
    for (let i = 0; i < PORTS.length; i += 4) {
      const batch = PORTS.slice(i, i + 4);
      const checked = await Promise.all(batch.map(async item => ({
        ...item,
        state: await probe(address, item.port) ? "open" as const : "closed_or_filtered" as const
      })));
      results.push(...checked);
    }
    return NextResponse.json({
      host, resolvedAddress: address, checkedAt: new Date().toISOString(),
      method: "TCP connect", portsChecked: results.length,
      results: results.filter(item => item.state === "open"),
      note: "Only common TCP ports were checked. Closed and filtered ports are grouped because a timeout cannot distinguish them."
    }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "Unable to complete the port assessment. Check the hostname and try again." }, { status: 500 });
  }
}
