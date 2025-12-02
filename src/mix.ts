import type { CHash } from "npm:@noble/hashes@2.0.1/utils.js";
import { utf8ToBytes } from "npm:@noble/hashes@2.0.1/utils.js";
import { expand } from "npm:@noble/hashes@2.0.1/hkdf.js";
import { shake256 } from "npm:@noble/hashes@2.0.1/sha3.js";
import { type Encoder, type Endian, toT } from "./utils.ts";

export function mix<T extends number | bigint>(
	h: CHash,
	arr: Uint8Array[],
	prk: Uint8Array,
	rounds: number,
	encoder: Encoder<T>,
	endian: Endian
): Uint8Array[] {
	// Initialize mixed elements
	const mixed = new Array<Uint8Array>(arr.length);
	for (let i = 0; i < arr.length; i++) {
		mixed[i] = arr[i];
	}
	// Temporary buffer for mixed elements
	const tmp = new Array<Uint8Array>(arr.length);
	for (let i = 0; i < arr.length; i++) {
		tmp[i] = new Uint8Array(arr[i].length);
	}
	// Allocate buffers for round, element positions, and tweak
	const index = new Uint8Array(encoder.byteSize);
	const pos = new Uint8Array(encoder.byteSize);
	const tweak = new Uint8Array(shake256.outputLen);
	// Apply rounds of mixing
	for (let i = 0; i < rounds; i++) {
		// Create info from round number, expand PRK into mixing key
		const info = utf8ToBytes("ROUND" + i.toString());
		const key = expand(h, prk, info, h.outputLen);
		// Create tweak from mixing key and round
		if (endian === 0) {
			encoder.littleEndian(0, toT(i, encoder), index);
		} else {
			encoder.bigEndian(0, toT(i, encoder), index);
		}
		h.create().update(key).update(index).digestInto(tweak);
		// Create sponge, absorb tweak
		const sponge = shake256.create();
		sponge.update(tweak);
		// Absorb all elements and positions
		for (let j = 0; j < arr.length; j++) {
			sponge.update(mixed[j]);
			if (endian === 0) {
				encoder.littleEndian(0, toT(j, encoder), pos);
			} else {
				encoder.bigEndian(0, toT(j, encoder), pos);
			}
			sponge.update(pos);
		}
		// Squeeze outputs from sponge
		for (let j = 0; j < arr.length; j++) {
			tmp[j] = sponge.xof(mixed[j].length);
			mixed[j] = tmp[j];
		}
	}
	return mixed;
}
