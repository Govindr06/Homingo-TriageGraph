/** Guard utilities for Express API Gateway */

export function hasDangerousKeys(obj: Record<string, unknown>): boolean {
  const keys = Object.keys(obj || {});
  return keys.includes("__proto__") || keys.includes("constructor") || keys.includes("prototype");
}

export function isAllowedWebhookOrigin(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" && !["169.254.169.254", "127.0.0.1", "localhost"].includes(parsed.hostname);
  } catch {
    return false;
  }
}
