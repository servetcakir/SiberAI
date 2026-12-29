import { type NextRequest, NextResponse } from "next/server";
import { isLocalRequest } from "@/lib/local-address";

/** The console has no sign-in, so with a real engine behind it, it answers only this computer. */
export function proxy(request: NextRequest) {
  if (!process.env.SIBERAI_API_URL || isLocalRequest(request.headers)) return NextResponse.next();
  return new NextResponse("Open the console at http://localhost on the computer that runs it.", { status: 403 });
}

export const config = { matcher: "/app/:path*" };
