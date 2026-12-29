const LOCAL_ADDRESS = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i;

/** Whether the browser used an address of this computer.
 *
 * A website can point its own name at this computer, so the name matters and not only where a request comes from.
 * Next.js can repeat a request to itself as "localhost". The other two headers still hold the name the browser used.
 */
export function isLocalRequest(headers: Pick<Headers, "get">) {
  const origin = headers.get("origin")?.replace(/^https?:\/\//i, "");
  const named = [headers.get("host"), headers.get("x-forwarded-host"), origin].filter((name) => name !== null && name !== undefined);
  return named.length > 0 && named.every((name) => LOCAL_ADDRESS.test(name));
}
