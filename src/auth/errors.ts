export class AuthError extends Error {
  /** Fixed by signing in again, not by retrying. */
  readonly signIn: boolean;

  constructor(message: string, signIn = false) {
    super(message);
    this.signIn = signIn;
  }
}
