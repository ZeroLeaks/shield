import { lastItem } from "./util";

// ---------------------------------------------------------------------------
// Code spans and fenced blocks (their contents are not rendered)
// ---------------------------------------------------------------------------

interface Fence {
  start: number;
  end: number;
  char: string;
  length: number;
}

function runLength(text: string, from: number, char: string): number {
  let i = from;
  while (text.charAt(i) === char) {
    i++;
  }
  return i - from;
}

/** Fence markers (``` or ~~~ with up to three spaces of indent at a line start), in order. */
function fenceMarkers(text: string): Fence[] {
  const markers: Fence[] = [];
  for (const char of ["`", "~"]) {
    const marker = char.repeat(3);
    let at = text.indexOf(marker);
    while (at !== -1) {
      const lineStart = text.lastIndexOf("\n", at - 1) + 1;
      const indent = at - lineStart;
      const length = runLength(text, at, char);
      if (indent <= 3 && text.slice(lineStart, at).trim() === "") {
        markers.push({ start: at, end: at + length, char, length });
      }
      at = text.indexOf(marker, at + length);
    }
  }
  return markers.sort((a, b) => a.start - b.start);
}

function fencedBlocks(text: string): [number, number][] {
  const blocks: [number, number][] = [];
  let open: Fence | null = null;
  for (const fence of fenceMarkers(text)) {
    if (!open) {
      open = fence;
    } else if (fence.char === open.char && fence.length >= open.length) {
      blocks.push([open.start, fence.end]);
      open = null;
    }
  }
  if (open) {
    blocks.push([open.start, text.length]);
  }
  return blocks;
}

export function insideAny(ranges: [number, number][], index: number): boolean {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const range = ranges[mid];
    if (index < range[0]) {
      hi = mid - 1;
    } else if (index >= range[1]) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

/**
 * Inline code spans (CommonMark): a backtick run opens a span that the next
 * run of the same length closes; runs with no partner are literal.
 */
function codeSpans(
  text: string,
  fences: [number, number][]
): [number, number][] {
  const starts: number[] = [];
  const lengths: number[] = [];
  let at = text.indexOf("`");
  while (at !== -1) {
    const length = runLength(text, at, "`");
    if (!insideAny(fences, at)) {
      starts.push(at);
      lengths.push(length);
    }
    at = text.indexOf("`", at + length);
  }
  // nextSame[i]: the next run with the same length as run i, or -1.
  const nextSame: number[] = new Array(starts.length);
  const lastSeen: number[] = [];
  for (let i = starts.length - 1; i >= 0; i--) {
    const length = lengths[i];
    nextSame[i] = lastSeen[length] ?? -1;
    lastSeen[length] = i;
  }
  const spans: [number, number][] = [];
  let i = 0;
  while (i < starts.length) {
    const close = nextSame[i];
    if (close === -1) {
      i++;
    } else {
      spans.push([starts[i], starts[close] + lengths[close]]);
      i = close + 1;
    }
  }
  return spans;
}

/** Merges two sorted range lists into one sorted list of disjoint ranges. */
function mergeSorted(
  a: [number, number][],
  b: [number, number][]
): [number, number][] {
  const merged: [number, number][] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    const takeA = j >= b.length || (i < a.length && a[i][0] <= b[j][0]);
    const range = takeA ? a[i] : b[j];
    if (takeA) {
      i++;
    } else {
      j++;
    }
    const previous = lastItem(merged);
    if (previous !== undefined && range[0] <= previous[1]) {
      previous[1] = Math.max(previous[1], range[1]);
    } else {
      merged.push([range[0], range[1]]);
    }
  }
  return merged;
}

export function codeRanges(text: string): [number, number][] {
  if (!text.includes("`")) {
    return text.includes("~~~") ? fencedBlocks(text) : [];
  }
  const fences =
    text.includes("```") || text.includes("~~~") ? fencedBlocks(text) : [];
  return mergeSorted(fences, codeSpans(text, fences));
}
