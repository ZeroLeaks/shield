const MAX_NAME_IN_MESSAGE = 64;

/** A name in a sentence for the model: quoted, and cut at 64 characters. */
export function shownName(name: string): string {
  return JSON.stringify(
    name.length > MAX_NAME_IN_MESSAGE
      ? `${name.slice(0, MAX_NAME_IN_MESSAGE)}...`
      : name
  );
}
