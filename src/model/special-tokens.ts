/**
 * Caller text must never become a special token. Tokenizers read a special
 * token's literal in text as that token: `<|endoftext|>` becomes the Large
 * model's end-of-text id, and `<s>` the Shield and Base models' start id.
 * Unigram tokenizers also reach `<s>` from text that only normalizes to it,
 * such as `＜s＞`, so turning off the tokenizer's special-token matching would
 * not be enough. The guard works on ids instead: a special token's id in the
 * encoding of caller text is replaced by the ids of its literal read as
 * plain text. Text whose encoding has no special id, which is all ordinary
 * text, is encoded exactly as before.
 *
 * The unknown token is left alone: characters the vocabulary lacks produce
 * it in ordinary text. The serving token counter (`server/tokenizer.ts`)
 * applies the same rule, so counts match the ids the model reads.
 */

import { ShieldError } from "../errors";

/** The parts of a transformers.js tokenizer the guard uses. */
export interface TextEncoderTokenizer {
  encode(text: string, options?: { add_special_tokens?: boolean }): number[];
  added_tokens?: ReadonlyArray<{
    content: string;
    id: number;
    special?: boolean;
  }>;
  unk_token_id?: number;
  model?: { unk_token_id?: number };
}

/** The special tokens caller text must not produce, by id: every special added token but the unknown token. */
export function protectedSpecialTokens(
  tokenizer: TextEncoderTokenizer
): Map<number, string> {
  const unknown = tokenizer.unk_token_id ?? tokenizer.model?.unk_token_id;
  const tokens = new Map<number, string>();
  for (const token of tokenizer.added_tokens ?? []) {
    if (token.special && token.id !== unknown && token.content) {
      tokens.set(token.id, token.content);
    }
  }
  return tokens;
}

/**
 * Encodes caller text without the tokenizer's own special tokens around it,
 * and without any special token from inside it.
 */
export function createTextEncoder(
  tokenizer: TextEncoderTokenizer
): (text: string) => number[] {
  const encode = (text: string): number[] =>
    tokenizer.encode(text, { add_special_tokens: false });
  const special = protectedSpecialTokens(tokenizer);
  if (special.size === 0) {
    return encode;
  }
  const forged = (ids: number[]): boolean => ids.some((id) => special.has(id));
  /** `text` as plain text: split after its first character until no part encodes to a special token. */
  const plain = (text: string): number[] => {
    const ids = encode(text);
    if (!forged(ids)) {
      return ids;
    }
    const [first, ...rest] = Array.from(text);
    if (first === undefined || rest.length === 0) {
      throw new ShieldError(
        "The tokenizer encodes a single character as a special token",
        "MODEL_TOKENIZER_UNSUPPORTED"
      );
    }
    return [...plain(first), ...plain(rest.join(""))];
  };
  const escapes = new Map<number, number[]>();
  for (const [id, content] of special) {
    escapes.set(id, plain(content));
  }
  return (text: string): number[] => {
    const ids = encode(text);
    if (!forged(ids)) {
      return ids;
    }
    return ids.flatMap((id) => escapes.get(id) ?? [id]);
  };
}
