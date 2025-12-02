import type { CHash } from "npm:@noble/hashes@2.0.1/utils.js";
import { hmac } from "npm:@noble/hashes@2.0.1/hmac.js";
import { utf8ToBytes } from "npm:@noble/hashes@2.0.1/utils.js";
import { expand, hkdf } from "npm:@noble/hashes@2.0.1/hkdf.js";
import { ctr } from "npm:@noble/ciphers@2.0.1/aes.js";
import { type Decoder, type Encoder, type Endian, toT } from "./utils.ts";

const D_2 = 0x02, D_3 = 0x03, D_4 = 0x04, D_5 = 0x05, D_6 = 0x06, D_7 = 0x07;

function commitment<T extends number | bigint>(
	h: CHash,
	arr: Uint8Array[],
	encoder: Encoder<T>,
	endian: Endian
): Uint8Array {
	// Allocate buffers for count, position, and length
	const count = new Uint8Array(encoder.byteSize);
	const pos = new Uint8Array(encoder.byteSize);
	const len = new Uint8Array(encoder.byteSize);
	// Initialize hasher
	const hasher = h.create();
	// Absorb domain byte
	hasher.update(new Uint8Array([D_2]));
	// Absorb element count
	if (endian === 0) {
		encoder.littleEndian(0, toT(arr.length, encoder), count);
	} else {
		encoder.bigEndian(0, toT(arr.length, encoder), count);
	}
	hasher.update(count);
	// For each element, commit to its position, length, and content
	for (let i = 0; i < arr.length; i++) {
		// Absorb element position, length, and contents
		if (endian === 0) {
			encoder.littleEndian(0, toT(i, encoder), pos);
			encoder.littleEndian(0, toT(arr[i].length, encoder), len);
		} else {
			encoder.bigEndian(0, toT(i, encoder), pos);
			encoder.bigEndian(0, toT(arr[i].length, encoder), len);
		}
		hasher.update(pos);
		hasher.update(len);
		hasher.update(arr[i]);
	}
	return hasher.digest();
}

function subkeys<T extends number | bigint>(
	h: CHash,
	arr: Uint8Array[],
	key: Uint8Array,
	commit: Uint8Array,
	encoder: Encoder<T>,
	endian: Endian
): Uint8Array[] {
	// Allocate subkeys buffer, buffers for position and length
	const kS = new Array<Uint8Array>(arr.length);
	const pos = new Uint8Array(encoder.byteSize);
	const len = new Uint8Array(encoder.byteSize);
	// Derive a subkey for each element
	for (let i = 0; i < arr.length; i++) {
		// Initialize MAC using key
		const mac = hmac.create(h, key);
		// Absorb domain byte, element properties, and commitment
		if (endian === 0) {
			encoder.littleEndian(0, toT(i, encoder), pos);
			encoder.littleEndian(0, toT(arr[i].length, encoder), len);
		} else {
			encoder.bigEndian(0, toT(i, encoder), pos);
			encoder.bigEndian(0, toT(arr[i].length, encoder), len);
		}
		mac.update(new Uint8Array([D_3]));
		mac.update(pos);
		mac.update(len);
		mac.update(arr[i]);
		mac.update(commit);
		// Use MAC digest as the subkey for the current element
		kS[i] = mac.digest();
	}
	return kS;
}

function indices<T extends number | bigint>(
	h: CHash,
	key: Uint8Array,
	commit: Uint8Array,
	n: T,
	s: T,
	counter: T,
	encoder: Encoder<T>,
	decoder: Decoder<T>,
	endian: Endian
): T[] {
	// Initialize indices array [0..n-1]
	const numN = Number(n);
	const numS = Number(s);
	const kI = Array.from({ length: numN }, (_, i) => toT(i, encoder));
	// Encode external counter
	const ctrBytesExt = new Uint8Array(encoder.byteSize);
	if (endian === 0) {
		encoder.littleEndian(0, counter, ctrBytesExt);
	} else {
		encoder.bigEndian(0, counter, ctrBytesExt);
	}
	// Initialize internal counter
	let ctr = toT(0, encoder);
	// Byte source from PRF closure
	// Produces the next 32 bytes of PRF output on each call
	const next = () => {
		// Encode internal counter
		const ctrBytesIn = new Uint8Array(encoder.byteSize);
		if (endian === 0) {
			encoder.littleEndian(0, ctr, ctrBytesIn);
		} else {
			encoder.bigEndian(0, ctr, ctrBytesIn);
		}
		ctr++;
		// Initialize MAC using key
		const mac = hmac.create(h, key);
		// Absorb domain byte, commitment, and counters
		mac.update(new Uint8Array([D_4]));
		mac.update(commit);
		mac.update(ctrBytesExt);
		mac.update(ctrBytesIn);
		// Return MAC digest as PRF bytes
		return mac.digest();
	};
	// Buffer of PRF bytes
	let p: Uint8Array = new Uint8Array(0);
	// Iterate until reaching subset size
	for (let i = 0; i < numS; i++) {
		// Limit range to unsigned integer limit
		const range = (typeof n === "bigint" ? n - BigInt(i) : n - i) as T;
		// Calculate remainder for rejection sampling
		const rem = (typeof range === "bigint"
			? (0n - range) % range
			: ((0 - range) % range) >>> 0) as T;
		// Draw v with rejection sampling
		let v: T;
		if (rem === toT(0, encoder)) {
			// Range divides integer limit evenly, no rejection needed
			// Verify enough bytes available
			if (p.length < encoder.byteSize) {
				p = next();
			}
			// Read integer from p
			if (endian === 0) {
				v = decoder.littleEndian(0, p.subarray(0, encoder.byteSize));
			} else {
				v = decoder.bigEndian(0, p.subarray(0, encoder.byteSize));
			}
			// Consume bytes
			p = p.subarray(encoder.byteSize);
		} else {
			// Apply rejection sampling to avoid modulo bias
			const limit = (typeof rem === "bigint"
				? (~rem & 0xFFFFFFFFFFFFFFFFn) + 1n
				: (0 - rem) >>> 0) as T;
			while (true) {
				// Verify enough bytes available
				if (p.length < encoder.byteSize) {
					p = next();
				}
				// Read integer from p
				if (endian === 0) {
					v = decoder.littleEndian(
						0,
						p.subarray(0, encoder.byteSize)
					);
				} else {
					v = decoder.bigEndian(
						0,
						p.subarray(0, encoder.byteSize)
					);
				}
				// Consume bytes
				p = p.subarray(encoder.byteSize);
				// Only accept v in range [0, limit)
				if (v < limit) {
					break;
				}
				// If v is out of range, draw another value
			}
		}
		// Map v into the indices array by modular reduction
		// of the remaining range size
		const j = (typeof v === "bigint"
			? Number(BigInt(i) + (v % (range as bigint)))
			: i + (v % (range as number))) as number;
		// Swap indices i and j
		[kI[i], kI[j]] = [kI[j], kI[i]];
	}
	return kI.slice(0, numS);
}

function combine<T extends number | bigint>(
	h: CHash,
	subkeys: Uint8Array[],
	indices: T[],
	commit: Uint8Array,
	counter: T,
	encoder: Encoder<T>,
	endian: Endian
): Uint8Array {
	// Encode external counter
	const ctrBytes = new Uint8Array(encoder.byteSize);
	if (endian === 0) {
		encoder.littleEndian(0, counter, ctrBytes);
	} else {
		encoder.bigEndian(0, counter, ctrBytes);
	}
	// Allocate XOR accumulator
	const acc = new Uint8Array(h.outputLen);
	// For all selected indices
	for (const i of indices) {
		// Initialize MAC using subkey
		const mac = hmac.create(h, subkeys[i as number]);
		// Absorb commitment and counter
		mac.update(new Uint8Array([D_5]));
		mac.update(commit);
		mac.update(ctrBytes);
		const Y = mac.digest();
		// acc ^= Y
		for (let j = 0; j < h.outputLen; j++) {
			acc[j] ^= Y[j];
		}
	}
	return acc;
}

function deriveKN<T extends number | bigint>(
	h: CHash,
	key: Uint8Array,
	commit: Uint8Array,
	counter: T,
	acc: Uint8Array,
	encoder: Encoder<T>,
	endian: Endian
): { prfKey: Uint8Array; nonce: Uint8Array } {
	// Set PRF key length based on hashing algorithm
	let keyLen: number;
	switch (true) {
		case h.outputLen >= 32:
			keyLen = 32;
			break;
		case h.outputLen >= 24:
			keyLen = 24;
			break;
		default:
			keyLen = 16;
	}
	// Encode external counter
	const ctrBytes = new Uint8Array(encoder.byteSize);
	if (endian === 0) {
		encoder.littleEndian(0, counter, ctrBytes);
	} else {
		encoder.bigEndian(0, counter, ctrBytes);
	}
	// Derive PRF key
	// Depends on commitment, counter, and accumulator
	let mac = hmac.create(h, key);
	mac.update(new Uint8Array([D_6]));
	mac.update(commit);
	mac.update(ctrBytes);
	mac.update(acc);
	const keyFull = mac.digest();
	const prfKey = new Uint8Array(keyLen);
	if (keyFull.length >= keyLen) {
		prfKey.set(keyFull.slice(0, keyLen));
	} else {
		// If hash output is too small, expand it with HKDF
		prfKey.set(keyFull);
		const rem = keyLen - keyFull.length;
		const okm = hkdf(
			h,
			keyFull,
			undefined,
			utf8ToBytes("AES_KEY_EXPANSION"),
			rem
		);
		prfKey.set(okm, keyFull.length);
	}
	// Derive PRF nonce
	// Depends on commitment and counter
	mac = hmac.create(h, key);
	mac.update(new Uint8Array([D_7]));
	mac.update(commit);
	mac.update(ctrBytes);
	const nonce = mac.digest().slice(0, 16);
	mac.destroy();
	// Return PRF key and nonce
	return { prfKey, nonce };
}

export function next<T extends number | bigint>(
	h: CHash,
	arr: Uint8Array[],
	context: string,
	prk: Uint8Array,
	subset: T,
	counter: T,
	encoder: Encoder<T>,
	decoder: Decoder<T>,
	endian: Endian,
	dst: Uint8Array
): void {
	// Create commitment
	const commit = commitment(h, arr, encoder, endian);
	// Expand PRK into keys for each step
	const dk1 = expand(h, prk, utf8ToBytes(`${context}-SUBKEYS`), h.outputLen);
	const dk2 = expand(h, prk, utf8ToBytes(`${context}-INDICES`), h.outputLen);
	const dk3 = expand(h, prk, utf8ToBytes(`${context}-PRF`), h.outputLen);
	// Create subkeys and select indices
	const kS = subkeys(h, arr, dk1, commit, encoder, endian);
	const kI = indices(
		h,
		dk2,
		commit,
		toT(arr.length, encoder),
		subset,
		counter,
		encoder,
		decoder,
		endian
	);
	// Bind each subkey to the commitment and counter, XOR into accumulator
	const acc = combine(h, kS, kI, commit, counter, encoder, endian);
	// Derive PRF key and nonce
	const { prfKey, nonce } = deriveKN(
		h,
		dk3,
		commit,
		counter,
		acc,
		encoder,
		endian
	);
	// Create zero bytes at the dst length
	const zero = new Uint8Array(dst.length);
	// Encrypt zero bytes using AES-256-CTR
	const cipher = ctr(prfKey, nonce);
	const bytes = cipher.encrypt(zero);
	// Fill dst using AES-CTR
	dst.set(bytes);
}
