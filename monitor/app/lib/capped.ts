/** the body of an answer, given up as soon as it is longer than `max` bytes */
export async function capped(res: Response, max: number): Promise<Buffer> {
  const parts: Uint8Array[] = [];
  let size = 0;
  for await (const c of (res.body ?? []) as unknown as AsyncIterable<Uint8Array>) {
    size += c.length;
    if (size > max) throw new Error('file too large');
    parts.push(c);
  }
  return Buffer.concat(parts);
}
