/**
 * A TypeScript implementation of the Subset Counter-Based Deterministic Random
 * Bit Generator (SC_DRBG).
 *
 * Provides a deterministic random bit generator that maintains an array of
 * seed material in its internal state (rather than a single seed), allowing
 * each output to be generated from a configurable subset of array elements.
 * @module
 * @author Jacob V. B. Haap <iacobus.xyz>
 * @license MIT
 */

import type { CHash } from "npm:@noble/hashes@2.0.1/utils.js";
import { concatBytes, utf8ToBytes } from "npm:@noble/hashes@2.0.1/utils.js";
import { expand, extract } from "npm:@noble/hashes@2.0.1/hkdf.js";
import { commit } from "./commit.ts";
import { mix } from "./mix.ts";
import { next } from "./prf.ts";
// deno-fmt-ignore
import { type Decoder, type DRBGInput, drbgInputToBytes, type Encoder, Endian,
	getUint32, getUint64, setUint32, setUint64,  toT} from "./utils.ts";

/**
 * Drbg is a Subset Counter-Based Deterministic Random Bit Generator (SC_DRBG).
 *
 * Generates pseudorandom bytes from an initial array of seed material.
 * The generator maintains an internal state that evolves after each output,
 * providing forward secrecy.
 *
 * # Security Considerations
 * The generator's security depends on the seed array containing sufficient
 * entropy. Low entropy inputs should be properly handled before use with
 * Drbg. The internal counter will throw an error if it reaches its maximum
 * value. Lastly, all outputs are deterministic given the same seed array,
 * context, and operations.
 */
export interface Drbg<T extends number | bigint> {
	/**
	 * Fill a destination buffer with random bytes, seeded by a subset of
	 * elements from the {@link Drbg} state. The subset is clamped to the seed
	 * array length.
	 *
	 * Generates output by finalizing a subset of elements from the array of
	 * seed material with the current counter value. Provides forward secrecy
	 * by updating the internal state after each call: re-mixing the seed
	 * material, deriving a new PRK from the mixed state, and incrementing the
	 * counter.
	 */
	fillBytesSubset(subset: T, dst: Uint8Array): void;
	/**
	 * Fill a destination buffer with random bytes.
	 *
	 * Generates output by finalizing all elements from the array of seed
	 * material with the current counter value. Provides forward secrecy by
	 * updating the internal state after each call: re-mixing the seed
	 * material, deriving a new PRK from the mixed state, and incrementing the
	 * counter.
	 */
	fillBytes(dst: Uint8Array): void;
	/**
	 * Return the next random 32 bit (number type) integer, seeded by a subset
	 * of elements from the {@link Drbg} state. The subset is clamped to the
	 * seed array length.
	 *
	 * Generates output by finalizing a subset of elements from the array of
	 * seed material with the current counter value. Provides forward secrecy
	 * by updating the internal state after each call. Decodes a 32 bit
	 * unsigned integer based on endianness from the state.
	 */
	uint32Subset(subset: T): number;
	/**
	 * Return the next random 32 bit (number type) integer.
	 *
	 * Generates output by finalizing a subset of elements from the array of
	 * seed material with the current counter value. Provides forward secrecy
	 * by updating the internal state after each call. Decodes a 32 bit
	 * unsigned integer based on endianness from the state.
	 */
	uint32(): number;
	/**
	 * Return the next random 64 bit (bigint type) integer, seeded by a subset
	 * of elements from the {@link Drbg} state. The subset is clamped to the
	 * seed array length.
	 *
	 * Generates output by finalizing a subset of elements from the array of
	 * seed material with the current counter value. Provides forward secrecy
	 * by updating the internal state after each call. Decodes a 64 bit
	 * unsigned integer based on endianness from the state.
	 */
	uint64Subset(subset: T): bigint;
	/**
	 * Return the next random 64 bit (bigint type) integer.
	 *
	 * Generates output by finalizing a subset of elements from the array of
	 * seed material with the current counter value. Provides forward secrecy
	 * by updating the internal state after each call. Decodes a 64 bit
	 * unsigned integer based on endianness from the state.
	 */
	uint64(): bigint;
}

interface State<T extends number | bigint> {
	h: CHash;
	arr: Uint8Array[];
	prk: Uint8Array;
	context: string;
	ctr: T;
	endian: Endian;
}

/**
 * Initialize represents the 32 bit (number) and 64 bit (bigint) available
 * versions of the initialization function for an array of seed material.
 */
export interface Initialize {
	_core(
		h: CHash,
		arr: DRBGInput,
		context: string | undefined,
		nonce: Uint8Array
	): { dk1: Uint8Array; dk2: Uint8Array };
	/**
	 * Initialize an array of seed material using 32 bit (number type)
	 * integers.
	 *
	 * First, creates commitments for all elements in the array of seed
	 * material, binding each to their position, length, and content. This
	 * helps to prevent reordering or substitution. Next, rounds of
	 * SHAKE256-based mixing are applied to diffuse entropy across all elements
	 * from the array of seed material. More rounds provide increased diffusion
	 * at a higher computational cost. One round should be suitable for most
	 * cases.
	 */
	uint32(
		h: CHash,
		arr: DRBGInput,
		context: string | undefined,
		nonce: Uint8Array,
		rounds: number,
		byteOrder: "LE" | "BE"
	): Uint8Array[];
	/**
	 * Initialize an array of seed material using 64 bit (bigint type)
	 * integers.
	 *
	 * First, creates commitments for all elements in the array of seed
	 * material, binding each to their position, length, and content. This
	 * helps to prevent reordering or substitution. Next, rounds of
	 * SHAKE256-based mixing are applied to diffuse entropy across all elements
	 * from the array of seed material. More rounds provide increased diffusion
	 * at a higher computational cost. One round should be suitable for most
	 * cases.
	 */
	uint64(
		h: CHash,
		arr: DRBGInput,
		context: string | undefined,
		nonce: Uint8Array,
		rounds: number,
		byteOrder: "LE" | "BE"
	): Uint8Array[];
}

/**
 * DrbgConstructor represents all possible constructors to initialize a
 * {@link Drbg} instance.
 */
export interface DrbgConstructor {
	_validate(h: CHash, arr: Uint8Array[]): void;
	/**
	 * Create a new {@link Drbg} instance, using a 32 bit (number type) counter
	 * and little-endian byte order, from an array of seed material and a
	 * context string.
	 *
	 * When the `init` parameter is `true`, the {@link initialize} function is
	 * called to process the seed material. Using a nonce created, this creates
	 * commitments and applies one round of mixing before creating the new
	 * instance from the processed material.
	 */
	newUint32LE(
		h: CHash,
		arr: DRBGInput,
		context: string | undefined,
		init: boolean
	): Drbg<number>;
	/**
	 * Create a new {@link Drbg} instance, using a 32 bit (number type) counter
	 * and big-endian byte order, from an array of seed material and a
	 * context string.
	 *
	 * When the `init` parameter is `true`, the {@link initialize} function is
	 * called to process the seed material. Using a nonce created, this creates
	 * commitments and applies one round of mixing before creating the new
	 * instance from the processed material.
	 */
	newUint32BE(
		h: CHash,
		arr: DRBGInput,
		context: string | undefined,
		init: boolean
	): Drbg<number>;
	/**
	 * Create a new {@link Drbg} instance, using a 64 bit (bigint type) counter
	 * and little-endian byte order, from an array of seed material and a
	 * context string.
	 *
	 * When the `init` parameter is `true`, the {@link initialize} function is
	 * called to process the seed material. Using a nonce created, this creates
	 * commitments and applies one round of mixing before creating the new
	 * instance from the processed material.
	 */
	newUint64LE(
		h: CHash,
		arr: DRBGInput,
		context: string | undefined,
		init: boolean
	): Drbg<bigint>;
	/**
	 * Create a new {@link Drbg} instance, using a 32 bit (bigint type) counter
	 * and big-endian byte order, from an array of seed material and a
	 * context string.
	 *
	 * When the `init` parameter is `true`, the {@link initialize} function is
	 * called to process the seed material. Using a nonce created, this creates
	 * commitments and applies one round of mixing before creating the new
	 * instance from the processed material.
	 */
	newUint64BE(
		h: CHash,
		arr: DRBGInput,
		context: string | undefined,
		init: boolean
	): Drbg<bigint>;
}

/** Initialize an array of seed material. */
export const initialize: Initialize = {
	_core(h, arr, context, nonce) {
		arr = drbgInputToBytes(arr);
		// PRK from HKDF-Extract, expand into commit and mix keys
		const prk = extract(h, concatBytes(...arr), nonce);
		// Commitments key
		let info = context + "-COMMIT";
		const dk1 = expand(h, prk, utf8ToBytes(info), h.outputLen);
		// Mixing key
		info = context + "-MIX";
		const dk2 = expand(h, prk, utf8ToBytes(info), h.outputLen);
		return { dk1, dk2 };
	},
	uint32(h, arr, context, nonce, rounds, byteOrder) {
		arr = drbgInputToBytes(arr);
		context = context === undefined ? "" : context;
		const { dk1, dk2 } = this._core(h, arr, context, nonce);
		const endian = byteOrder === "LE"
			? Endian.LittleEndian
			: Endian.BigEndian;
		// Commit each element to their position, length, and content
		const committed = commit(h, arr, dk1, setUint32, endian);
		// Mix with rounds of SHAKE256 for entropy diffusion across elements
		return mix(h, committed, dk2, rounds, setUint32, endian);
	},
	uint64(h, arr, context, nonce, rounds, byteOrder) {
		arr = drbgInputToBytes(arr);
		context = context === undefined ? "" : context;
		const { dk1, dk2 } = this._core(h, arr, context, nonce);
		const endian = byteOrder === "LE"
			? Endian.LittleEndian
			: Endian.BigEndian;
		// Commit each element to their position, length, and content
		const committed = commit(h, arr, dk1, setUint64, endian);
		// Mix with rounds of SHAKE256 for entropy diffusion across elements
		return mix(h, committed, dk2, rounds, setUint64, endian);
	}
};

function newDrbg<T extends number | bigint>(
	d: State<T>,
	encoder: Encoder<T>,
	decoder: Decoder<T>
): Drbg<T> {
	function fillBytesSubset(subset: T, dst: Uint8Array): void {
		// Check to prevent counter overflow
		if (typeof d.ctr === "bigint" && d.ctr > 0xFFFFFFFFFFFFFFFFn) {
			throw new RangeError("counter exhausted uint64 range");
		} else if (typeof d.ctr === "number" && d.ctr > 0xFFFFFFFF) {
			throw new RangeError("counter exhausted uint32 range");
		}
		// Finalize subset of elements using PRK and counter
		next(
			d.h,
			d.arr,
			d.context,
			d.prk,
			subset,
			d.ctr,
			encoder,
			decoder,
			d.endian,
			dst
		);
		d.ctr++;
		// Prepend the context to the label
		let label = d.context + "-UPDATE";
		// PRK to re-mix elements
		let tmpPrk = extract(d.h, dst, utf8ToBytes(label));
		// Mix the array from the current state
		const tmpArr = mix(d.h, d.arr, tmpPrk, 1, encoder, d.endian);
		// Prepend the context to the label
		label = d.context + "-NEXT";
		// PRK for the updated state, used in the next PRF call
		tmpPrk = extract(d.h, concatBytes(...tmpArr), utf8ToBytes(label));
		// Update instance with mixed array and new PRK
		d.arr = tmpArr;
		d.prk = tmpPrk;
	}
	function fillBytes(dst: Uint8Array): void {
		fillBytesSubset(d.arr.length as T, dst);
	}
	function uint32Subset(subset: T): number {
		const buf = new Uint8Array(4);
		fillBytesSubset(subset, buf);
		// Decode based on endianness
		return d.endian === 0
			? getUint32.littleEndian(0, buf) as number
			: getUint32.bigEndian(0, buf) as number;
	}
	function uint32(): number {
		return uint32Subset(d.arr.length as T);
	}
	function uint64Subset(subset: T): bigint {
		const buf = new Uint8Array(8);
		fillBytesSubset(subset, buf);
		// Decode based on endianness
		return d.endian === 0
			? getUint64.littleEndian(0, buf) as bigint
			: getUint64.bigEndian(0, buf) as bigint;
	}
	function uint64(): bigint {
		return uint64Subset(d.arr.length as T);
	}
	return {
		fillBytesSubset,
		fillBytes,
		uint32Subset,
		uint32,
		uint64Subset,
		uint64
	};
}

function newFrom<T extends number | bigint>(
	h: CHash,
	arr: Uint8Array[],
	context: string | undefined,
	encoder: Encoder<T>,
	decoder: Decoder<T>,
	endian: Endian
) {
	// Prepend the context to the label
	context = context === undefined ? "" : context;
	const label = context + "-OUTPUT";
	// PRK from HKDF-Extract
	const prk = extract(h, concatBytes(...arr), utf8ToBytes(label));
	// Create Drbg state
	const state: State<T> = {
		h,
		arr: arr,
		prk,
		context,
		ctr: toT(0, encoder),
		endian
	};
	// Return Drbg instance
	return newDrbg(state, encoder, decoder);
}

/** Create a new Subset Counter-Based Deterministic Random Bit Generator. */
export const sc_drbg: DrbgConstructor = {
	_validate(h, arr) {
		const outLen = h.outputLen;
		if (outLen < 16) {
			throw new SyntaxError(
				`hash output length ${outLen} bytes is below minimum 16 bytes`
			);
		}
		if (arr.length === 0) {
			throw new SyntaxError("array cannot be empty");
		}
		for (let i = 0; i < arr.length; i++) {
			if (arr[i].length === 0) {
				throw new SyntaxError(`array element at index ${i} is empty`);
			}
		}
	},
	newUint32LE(h, arr, context, init) {
		arr = drbgInputToBytes(arr);
		this._validate(h, arr);
		if (init) {
			const hasher = h.create();
			hasher.update(concatBytes(...arr));
			const nonce = hasher.digest();
			const arrInit = initialize.uint32(h, arr, context, nonce, 1, "LE");
			return newFrom(h, arrInit, context, setUint32, getUint32, 0);
		} else {
			return newFrom(h, arr, context, setUint32, getUint32, 0);
		}
	},
	newUint32BE(h, arr, context, init) {
		arr = drbgInputToBytes(arr);
		this._validate(h, arr);
		if (init) {
			const hasher = h.create();
			hasher.update(concatBytes(...arr));
			const nonce = hasher.digest();
			const arrInit = initialize.uint32(h, arr, context, nonce, 1, "BE");
			return newFrom(h, arrInit, context, setUint32, getUint32, 1);
		} else {
			return newFrom(h, arr, context, setUint32, getUint32, 1);
		}
	},
	newUint64LE(h, arr, context, init) {
		arr = drbgInputToBytes(arr);
		this._validate(h, arr);
		if (init) {
			const hasher = h.create();
			hasher.update(concatBytes(...arr));
			const nonce = hasher.digest();
			const arrInit = initialize.uint64(h, arr, context, nonce, 1, "LE");
			return newFrom(h, arrInit, context, setUint64, getUint64, 0);
		} else {
			return newFrom(h, arr, context, setUint64, getUint64, 0);
		}
	},
	newUint64BE(h, arr, context, init) {
		arr = drbgInputToBytes(arr);
		this._validate(h, arr);
		if (init) {
			const hasher = h.create();
			hasher.update(concatBytes(...arr));
			const nonce = hasher.digest();
			const arrInit = initialize.uint64(h, arr, context, nonce, 1, "BE");
			return newFrom(h, arrInit, context, setUint64, getUint64, 1);
		} else {
			return newFrom(h, arr, context, setUint64, getUint64, 1);
		}
	}
};
