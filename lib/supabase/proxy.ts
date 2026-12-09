import { createServerClient } from "@supabase/ssr";
import { NextResponse, type NextRequest } from "next/server";

export async function updateSession(request: NextRequest) {
  let response = NextResponse.next({ request });
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;
  if (!url || !key) return response;

  const supabase = createServerClient(url, key, {
    cookies: {
      getAll: () => request.cookies.getAll(),
      setAll(cookiesToSet, headers) {
        cookiesToSet.forEach(({ name, value }) => request.cookies.set(name, value));
        response = NextResponse.next({ request });
        cookiesToSet.forEach(({ name, value, options }) => response.cookies.set(name, value, options));
        Object.entries(headers).forEach(([name, value]) => response.headers.set(name, value));
      },
    },
  });

  const { data } = await supabase.auth.getClaims();
  const path = request.nextUrl.pathname;
  const isPublic = path === "/login" || path === "/signup" || path === "/pending" || path.startsWith("/auth/") || path.startsWith("/api/health");

  if (!data?.claims) {
    if (!isPublic) {
      const loginUrl = request.nextUrl.clone();
      loginUrl.pathname = "/login";
      loginUrl.searchParams.set("next", path);
      return NextResponse.redirect(loginUrl);
    }
    return response;
  }

  const userId = String(data.claims.sub || "");
  const { data: access } = await supabase
    .from("workspace_access")
    .select("status")
    .eq("user_id", userId)
    .maybeSingle();
  const approved = access?.status === "approved";

  if (!approved && path !== "/pending" && !path.startsWith("/auth/") && path !== "/api/health") {
    const pendingUrl = request.nextUrl.clone();
    pendingUrl.pathname = "/pending";
    pendingUrl.search = "";
    return NextResponse.redirect(pendingUrl);
  }

  if (approved && (path === "/login" || path === "/signup" || path === "/pending")) {
    const homeUrl = request.nextUrl.clone();
    homeUrl.pathname = "/";
    homeUrl.search = "";
    return NextResponse.redirect(homeUrl);
  }

  return response;
}
