import { parseJsonLoose } from "./util.ts";

export interface CmdResult {
  ok: boolean;
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  notFound: boolean;
}

export async function runCommand(
  cmd: string,
  args: string[],
  timeoutMs = 6000,
  env?: Record<string, string>,
): Promise<CmdResult> {
  let proc: ReturnType<typeof Bun.spawn>;
  try {
    proc = Bun.spawn([cmd, ...args], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      env: env ? { ...process.env, ...env } : process.env,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      code: 127,
      stdout: "",
      stderr: msg,
      timedOut: false,
      notFound: /ENOENT|not found|no such file/i.test(msg),
    };
  }

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    try {
      proc.kill("SIGKILL");
    } catch {
      // Process already gone.
    }
  }, timeoutMs);

  try {
    const [stdout, stderr, code] = await Promise.all([
      new Response(proc.stdout as ReadableStream<Uint8Array>).text(),
      new Response(proc.stderr as ReadableStream<Uint8Array>).text(),
      proc.exited.catch(() => null),
    ]);
    const exitCode = typeof code === "number" ? code : null;
    const notFound =
      exitCode === 127 ||
      /command not found|is not recognized as an internal or external command|No such file or directory/i.test(stderr);
    return {
      ok: exitCode === 0 && !timedOut,
      code: exitCode,
      stdout: stdout.trim(),
      stderr: stderr.trim(),
      timedOut,
      notFound,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      code: null,
      stdout: "",
      stderr: msg,
      timedOut,
      notFound: false,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runPowerShell(script: string, timeoutMs = 12000): Promise<CmdResult> {
  return runCommand(
    "powershell",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
    timeoutMs,
  );
}

export async function runPowerShellJson<T = unknown>(script: string, timeoutMs = 12000): Promise<T | null> {
  const res = await runPowerShell(script, timeoutMs);
  if (!res.stdout) return null;
  return parseJsonLoose<T>(res.stdout);
}

export function commandMissing(res: CmdResult): boolean {
  return res.notFound || res.code === 127;
}

export function firstLine(text: string): string {
  return text.split(/\r?\n/).map((l) => l.trim()).find(Boolean) ?? "";
}
