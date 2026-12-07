/** The model worker is not serving: it failed, is being replaced, or is closed. */
export class ModelUnavailableError extends Error {
  readonly scope = "worker" as const;

  constructor() {
    super("Model worker unavailable");
  }
}

/** This request failed; the model worker that ran it keeps serving. */
export class ModelRequestError extends Error {
  readonly scope = "request" as const;

  constructor() {
    super("Model request failed");
  }
}

/**
 * Whether `error` is already accounted for by a model worker's own health:
 * a failure of one request, or of a worker its supervisor replaces. Neither
 * says the classifier as a whole is broken.
 */
export function isScopedModelError(error: unknown): boolean {
  return (
    error instanceof Error &&
    "scope" in error &&
    (error.scope === "request" || error.scope === "worker")
  );
}
