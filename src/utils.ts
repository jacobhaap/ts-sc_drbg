/**
 * Provides SC_DRBG utility functions.
 * @module
 * @author Jacob V. B. Haap <iacobus.xyz>
 * @license MIT
 */

/** Byte order for integer encoding and decoding. */
export enum Endian {
	LittleEndian = 0,
	BigEndian
}

/**
 * Encoder represents an integer encoder supporting both little-endian
 * and big-endian byte order.
 */
export interface Encoder<T> {
	littleEndian: (offset: number, v: T, dst: Uint8Array) => void;
	bigEndian: (offset: number, v: T, dst: Uint8Array) => void;
	byteSize: number;
}

/**
 * Decoder represents an integer decoder supporting both little-endian
 * and big-endian byte order.
 */
export interface Decoder<T> {
	littleEndian: (offset: number, src: Uint8Array) => T;
	bigEndian: (offset: number, src: Uint8Array) => T;
}

/** An array containing strings or byte arrays. */
export type DRBGInput = string[] | Uint8Array[];

/** Represent a value as a `T` generic integer type. */
export function toT<T extends number | bigint>(
	v: number,
	encoder: Encoder<T>
): T {
	return (encoder.byteSize === 8 ? BigInt(v) : v) as T;
}

/** Store a 32 bit integer in a destination buffer at a given offset. */
export const setUint32: Encoder<number> = {
	littleEndian(offset: number, v: number, dst: Uint8Array) {
		// Use little-endian byte order
		dst[offset + 0] = v & 0xFF, dst[offset + 1] = (v >>> 8) & 0xFF;
		dst[offset + 2] = (v >>> 16) & 0xFF,
			dst[offset + 3] = (v >>> 24) & 0xFF;
	},
	bigEndian(offset: number, v: number, dst: Uint8Array) {
		// Use big-endian byte order
		dst[offset + 0] = (v >>> 24) & 0xFF,
			dst[offset + 1] = (v >>> 16) & 0xFF;
		dst[offset + 2] = (v >>> 8) & 0xFF, dst[offset + 3] = v & 0xFF;
	},
	byteSize: 4
};

/**
 * Read four bytes from a source buffer at a given offset to yield
 * a 32 bit integer.
 */
export const getUint32: Decoder<number> = {
	littleEndian(offset: number, src: Uint8Array) {
		// Use little-endian byte order
		return ((src[offset]) | (src[offset + 1] << 8) |
			(src[offset + 2] << 16) | (src[offset + 3] << 24)) >>> 0;
	},
	bigEndian(offset: number, src: Uint8Array) {
		// Use big-endian byte order
		return ((src[offset] << 24) | (src[offset + 1] << 16) |
			(src[offset + 2] << 8) | src[offset + 3]) >>> 0;
	}
};

/** Store a 64 bit integer in a destination buffer at a given offset. */
export const setUint64: Encoder<bigint> = {
	littleEndian(offset: number, v: bigint, dst: Uint8Array) {
		// Use little-endian byte order
		dst[offset + 0] = Number(v & 0xFFn);
		dst[offset + 1] = Number((v >> 8n) & 0xFFn);
		dst[offset + 2] = Number((v >> 16n) & 0xFFn);
		dst[offset + 3] = Number((v >> 24n) & 0xFFn);
		dst[offset + 4] = Number((v >> 32n) & 0xFFn);
		dst[offset + 5] = Number((v >> 40n) & 0xFFn);
		dst[offset + 6] = Number((v >> 48n) & 0xFFn);
		dst[offset + 7] = Number((v >> 56n) & 0xFFn);
	},
	bigEndian(offset: number, v: bigint, dst: Uint8Array) {
		// Use big-endian byte order
		dst[offset + 0] = Number((v >> 56n) & 0xFFn);
		dst[offset + 1] = Number((v >> 48n) & 0xFFn);
		dst[offset + 2] = Number((v >> 40n) & 0xFFn);
		dst[offset + 3] = Number((v >> 32n) & 0xFFn);
		dst[offset + 4] = Number((v >> 24n) & 0xFFn);
		dst[offset + 5] = Number((v >> 16n) & 0xFFn);
		dst[offset + 6] = Number((v >> 8n) & 0xFFn);
		dst[offset + 7] = Number(v & 0xFFn);
	},
	byteSize: 8
};

/**
 * Read four bytes from a source buffer at a given offset to yield
 * a 64 bit integer.
 */
export const getUint64: Decoder<bigint> = {
	littleEndian(offset: number, src: Uint8Array) {
		// Use little-endian byte order
		return BigInt(src[offset]) |
			(BigInt(src[offset + 1]) << 8n) |
			(BigInt(src[offset + 2]) << 16n) |
			(BigInt(src[offset + 3]) << 24n) |
			(BigInt(src[offset + 4]) << 32n) |
			(BigInt(src[offset + 5]) << 40n) |
			(BigInt(src[offset + 6]) << 48n) |
			(BigInt(src[offset + 7]) << 56n);
	},
	bigEndian(offset: number, src: Uint8Array) {
		// Use big-endian byte order
		return (BigInt(src[offset]) << 56n) |
			(BigInt(src[offset + 1]) << 48n) |
			(BigInt(src[offset + 2]) << 40n) |
			(BigInt(src[offset + 3]) << 32n) |
			(BigInt(src[offset + 4]) << 24n) |
			(BigInt(src[offset + 5]) << 16n) |
			(BigInt(src[offset + 6]) << 8n) |
			BigInt(src[offset + 7]);
	}
};

function encode(arr: string[]): Uint8Array[] {
	const out = new Array<Uint8Array>(arr.length);
	const encoder = new TextEncoder();
	for (let i = 0; i < arr.length; i++) {
		out[i] = encoder.encode(arr[i]);
	}
	return out;
}

function assertBytes(arr: Uint8Array[]): Uint8Array[] {
	for (let i = 0; i < arr.length; i++) {
		if (!(arr[i] instanceof Uint8Array)) {
			throw new TypeError("invalid byte array");
		}
	}
	return arr;
}

/**
 * Ensures binary data from {@link DRBGInput}.
 *
 * Converts strings, asserts byte arrays. Encorces homogeneity to avoid mixed arrays.
 */
export function drbgInputToBytes(data: DRBGInput): Uint8Array[] {
	if (data.length === 0) { return []; }
	const error = new TypeError("invalid PRNGInput");
	// Try string array
	if (typeof data[0] === "string") {
		// Avoid mixed arrays
		for (let i = 1; i < data.length; i++) {
			if (typeof data[i] !== "string") { throw error; }
		}
		return encode(data as string[]);
	}
	// Try array of byte arrays
	if (data[0] instanceof Uint8Array) {
		// Avoid mixed arrays
		for (let i = 1; i < data.length; i++) {
			if (!(data[i] instanceof Uint8Array)) { throw error; }
		}
		return assertBytes(data as Uint8Array[]);
	}
	throw error;
}
