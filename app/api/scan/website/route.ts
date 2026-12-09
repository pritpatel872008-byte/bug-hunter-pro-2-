import { NextRequest, NextResponse } from "next/server";
import { requireUser } from "@/lib/supabase/require-user";
import dns from "node:dns/promises";
import net from "node:net";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function publicIp(ip: string) {
  if (net.isIPv4(ip)) {
    const [a,b] = ip.split(".").map(Number);
    return !(a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224);
  }
  return net.isIPv6(ip) && ip !== "::1" && !/^(fc|fd|fe[89ab])/i.test(ip);
}

export async function POST(req: NextRequest) {
  const auth = await requireUser();
  if (auth.response) return auth.response;
  try {
    const body = await req.json();
    if (body?.authorized !== true) return NextResponse.json({ error: "Authorization confirmation is required." }, { status: 403 });
    const input = typeof body?.url === "string" ? body.url.trim() : "";
    if (!input || input.length > 2048) return NextResponse.json({ error: "Enter a valid website URL." }, { status: 400 });
    const url = new URL(/^https?:\/\//i.test(input) ? input : "https://" + input);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
      return NextResponse.json({ error: "Only public HTTP or HTTPS website URLs are supported." }, { status: 400 });
    }
    const records = await dns.lookup(url.hostname, { all: true, verbatim: true });
    if (!records.length || records.some(r => !publicIp(r.address))) {
      return NextResponse.json({ error: "Private, local, and restricted network destinations are not allowed." }, { status: 400 });
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    let response: Response;
    try {
      response = await fetch(url, {
        method: "GET", redirect: "manual", signal: controller.signal,
        headers: { "User-Agent": "BugHunterPro-Security-Assessment/1.0" }
      });
    } finally { clearTimeout(timer); }
    const headers = response.headers;
    const checks = [
      { id: "hsts", name: "HTTP Strict Transport Security", header: "strict-transport-security", recommended: url.protocol === "https:" },
      { id: "csp", name: "Content Security Policy", header: "content-security-policy", recommended: true },
      { id: "frame", name: "Frame protection", header: "x-frame-options", recommended: true },
      { id: "nosniff", name: "MIME sniffing protection", header: "x-content-type-options", recommended: true },
      { id: "referrer", name: "Referrer Policy", header: "referrer-policy", recommended: true },
      { id: "permissions", name: "Permissions Policy", header: "permissions-policy", recommended: true }
    ].map(item => ({
      id: item.id, name: item.name, present: headers.has(item.header),
      value: headers.get(item.header), recommendation: item.recommended
    }));
    const checkedAt = new Date().toISOString();
    const { data: asset, error: assetError } = await auth.supabase!.from("assets").upsert(
      { user_id: auth.user!.id, kind: "domain", target: url.origin, label: url.hostname },
      { onConflict: "user_id,kind,target" }
    ).select("id").single();
    if (assetError) return NextResponse.json({ error: "Website checked, but the asset could not be saved." }, { status: 500 });
    const missing = checks.filter(item => item.recommendation && !item.present);
    const summary = { url: url.toString(), httpStatus: response.status, https: url.protocol === "https:", checks: checks.length, missingHeaders: missing.length };
    const { data: run, error: runError } = await auth.supabase!.from("scan_runs").insert({
      user_id: auth.user!.id, asset_id: asset.id, scan_type: "website_headers", status: "completed",
      summary, started_at: checkedAt, completed_at: checkedAt
    }).select("id").single();
    if (runError) return NextResponse.json({ error: "Website check completed but scan history could not be saved." }, { status: 500 });
    if (missing.length) {
      const rows = missing.map(item => ({
        user_id: auth.user!.id, scan_id: run.id, title: item.name + " header missing",
        description: "The response did not include the recommended " + item.name + " header.",
        severity: item.id === "hsts" ? "medium" : "low", status: "open",
        evidence: { url: url.toString(), header: item.id }, remediation: "Configure the " + item.name + " response header with a policy appropriate for the application."
      }));
      const { error } = await auth.supabase!.from("findings").insert(rows);
      if (error) return NextResponse.json({ error: "Website scan saved, but findings could not be stored." }, { status: 500 });
    }
    return NextResponse.json({
      scanId: run.id, url: url.toString(), checkedAt, httpStatus: response.status,
      https: url.protocol === "https:", headers: checks, serverHeader: headers.get("server"),
      poweredByHeader: headers.get("x-powered-by"),
      note: "This is a non-invasive HTTP response-header review, not a penetration test."
    }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "Website check failed. Confirm the URL is reachable and try again." }, { status: 502 });
  }
}
