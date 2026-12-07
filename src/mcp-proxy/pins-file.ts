/**
 * The `--pins` file: the tool pins `shieldMcpClient` keeps, saved as JSON so
 * a tool whose definition changes between runs is still flagged.
 */

import { readFileSync } from "node:fs";
import { rename, writeFile } from "node:fs/promises";
import type { ToolPins } from "../tools";
import { isJsonObject } from "../type-guards";

/** Thrown for a pins file that exists but can't be used. */
export class PinsFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PinsFileError";
  }
}

/** Sets an own property, even one named `__proto__`. */
function setPin(pins: ToolPins, name: string, pin: string): void {
  Object.defineProperty(pins, name, {
    value: pin,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/** Pins from a pins file's text. Throws `PinsFileError` unless it is a JSON object of strings. */
export function parsePins(text: string): ToolPins {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new PinsFileError(`not valid JSON: ${detail}`);
  }
  if (!isJsonObject(parsed)) {
    throw new PinsFileError("the pins must be a JSON object");
  }
  const pins: ToolPins = Object.create(null);
  for (const name of Object.keys(parsed)) {
    const pin = parsed[name];
    if (typeof pin !== "string") {
      throw new PinsFileError(
        `the pin for tool ${JSON.stringify(name)} must be a string`
      );
    }
    setPin(pins, name, pin);
  }
  return pins;
}

/**
 * The pins saved in `file`, or none when the file doesn't exist yet. A file
 * that exists but can't be read or parsed throws: starting without its pins
 * would accept every tool that changed.
 */
export function loadPins(file: string): ToolPins {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return Object.create(null);
    }
    throw error;
  }
  return parsePins(text);
}

export interface PinsSaver {
  /** Saves `pins` when tools were pinned since the last save. Never rejects. */
  save(): Promise<void>;
}

/**
 * Saves `pins` to `file` whenever it has grown. The JSON goes to a temporary
 * file beside it and is renamed into place, so a crash mid-write leaves the
 * old pins, never half a file. Saves run one at a time.
 */
export function createPinsSaver(
  file: string,
  pins: ToolPins,
  onError: (error: unknown) => void
): PinsSaver {
  let saved = Object.keys(pins).length;
  let queue: Promise<void> = Promise.resolve();
  const write = async (): Promise<void> => {
    const count = Object.keys(pins).length;
    if (count === saved) {
      return;
    }
    const temporary = `${file}.${process.pid}.tmp`;
    try {
      await writeFile(temporary, `${JSON.stringify(pins, null, 2)}\n`);
      await rename(temporary, file);
      saved = count;
    } catch (error) {
      onError(error);
    }
  };
  return {
    save() {
      queue = queue.then(write);
      return queue;
    },
  };
}
