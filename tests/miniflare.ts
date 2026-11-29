import { convertV4MiniflareOptions, Miniflare, type V4MiniflareOptions } from 'miniflare';

export function startMiniflare(options: V4MiniflareOptions): Miniflare {
  return new Miniflare(convertV4MiniflareOptions(options));
}
