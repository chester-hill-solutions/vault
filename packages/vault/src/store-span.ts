import { SpanStatusCode, trace, type Span } from "@opentelemetry/api";

/**
 * Run one store operation under its own vault span.
 *
 * Shared by every storage adapter so the "work happens once" property, and the
 * rule that telemetry can never change a storage outcome, are written once.
 * `startActiveSpan` invokes its callback even when the tracer throws, so the
 * work is started inside the callback and reused if the provider fails.
 */
export function vaultStoreOperation<T>(
  spanName: string,
  execute: () => Promise<T>,
): Promise<T> {
  let work: Promise<T> | undefined;
  const run = async (span?: Span): Promise<T> => {
    try {
      const value = await execute();
      try {
        span?.setStatus({ code: SpanStatusCode.OK });
      } catch {
        /* telemetry is best effort */
      }
      return value;
    } catch (error) {
      try {
        span?.setStatus({ code: SpanStatusCode.ERROR });
      } catch {
        /* preserve the storage error */
      }
      throw error;
    } finally {
      try {
        span?.end();
      } catch {
        /* telemetry cannot change the outcome */
      }
    }
  };

  try {
    const pending = trace
      .getTracer("@chester-hill-solutions/vault")
      .startActiveSpan(
        spanName,
        span => (work ??= Promise.resolve().then(() => run(span))),
      );
    if (pending !== work) void Promise.resolve(pending).catch(() => {});
  } catch {
    /* preserve storage access when tracing is unavailable */
  }

  return (work ??= Promise.resolve().then(() => run()));
}
