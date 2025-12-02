import type { CHash } from "npm:@noble/hashes@2.0.1/utils.js";
import { hmac } from "npm:@noble/hashes@2.0.1/hmac.js";
import { type Encoder, type Endian, toT } from "./utils.ts";

const D_1 = 0x01;

export function commit<T extends number | bigint>(
	h: CHash,
	arr: Uint8Array[],
	key: Uint8Array,
	encoder: Encoder<T>,
	endian: Endian
): Uint8Array[] {
	// Initialize element commitments
	const commits = new Array<Uint8Array>(arr.length);
	// Allocate buffers for position and length
	const pos = new Uint8Array(encoder.byteSize);
	const len = new Uint8Array(encoder.byteSize);
	// Commit each element to its position, length, and content
	for (let i = 0; i < arr.length; i++) {
		// Initialize MAC using key
		const mac = hmac.create(h, key);
		// Absorb domain byte
		mac.update(Uint8Array.of(D_1));
		// Absorb element position, length, and contents
		if (endian === 0) {
			encoder.littleEndian(0, toT(i, encoder), pos);
			encoder.littleEndian(0, toT(arr[i].length, encoder), len);
		} else {
			encoder.bigEndian(0, toT(i, encoder), pos);
			encoder.bigEndian(0, toT(arr[i].length, encoder), len);
		}
		mac.update(pos);
		mac.update(len);
		mac.update(arr[i]);
		// Add commitment to element commitments
		const tmp = mac.digest();
		commits[i] = tmp;
	}
	return commits;
}
