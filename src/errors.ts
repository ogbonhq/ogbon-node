export class OgbonError extends Error {
  /** HTTP status from Ogbon, when there was one. */
  readonly status?: number;
  /** Ogbon's error code, such as `invalid_secret_key`, or `timeout` and `network_error`. */
  readonly code: string;

  constructor(message: string, code: string, status?: number) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    this.status = status;
  }
}

/** The secret key is missing, revoked or wrong (HTTP 401). */
export class OgbonAuthenticationError extends OgbonError {}

/** The request was not valid (HTTP 400). */
export class OgbonInvalidRequestError extends OgbonError {}

/** The thing asked for doesn't exist, such as an unknown session (HTTP 404). */
export class OgbonNotFoundError extends OgbonError {}

/** Too many requests (HTTP 429). */
export class OgbonRateLimitError extends OgbonError {}

/** Ogbon had a problem (HTTP 5xx) or sent something that wasn't JSON. */
export class OgbonAPIError extends OgbonError {}

/** Ogbon could not be reached. */
export class OgbonConnectionError extends OgbonError {}

/** Ogbon didn't answer in time. */
export class OgbonTimeoutError extends OgbonError {}

/** A webhook's signature didn't match, or it was too old. */
export class OgbonSignatureError extends OgbonError {}
