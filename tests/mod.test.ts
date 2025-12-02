import { sha3_256 } from "npm:@noble/hashes@2.0.1/sha3.js";
import { hexToBytes } from "npm:@noble/hashes@2.0.1/utils.js";
import { assertEquals } from "jsr:@std/assert@1.0.15";
import { sc_drbg } from "@iacobus/sc-drbg";

function getSeedVector(): Uint8Array[] {
	let hexStrings = [
		"ca33496c5c9e5f3ce6e932a0670d320f",
		"e17baaae2056f7cea2083482f9818b1c",
		"2c1aef2c624598ae937eed2b5ad9448b",
		"6932a3726327aa4a092771dabf198fc7",
		"fe9fe0c3b16f8ae27b09856bd0f487d1",
		"87c83f8f122b3bcccf42a97f487133f9",
		"5bc58505a5cc3406168facc39ba0f5dc"
	];
	const arr = new Array<Uint8Array>(hexStrings.length);
	for (let i = 0; i < hexStrings.length; i++) {
		arr[i] = hexToBytes(hexStrings[i]);
	}
	return arr;
}

const CONTEXT = "some-test-app";

Deno.test(`SC_DRBG 32 bit, LE byte order`, async (t) => {
	const uint32LEUint32 = [
		2296859039,
		3520090129,
		755322988,
		1089056308,
		1233950592
	];
	const uint32LEUint64 = [
		14627290128518171039n,
		14312161537058068219n,
		15005291635268623789n,
		3355993008263979106n,
		14800901245741747956n
	];
	// Get seed elements from hex strings
	const arr = getSeedVector();
	// Create DRBG using SHA3-256, 32 bit counter, little-endian
	let drbg = sc_drbg.newUint32LE(sha3_256, arr, CONTEXT, true);
	// Check that each generated uint32 matches expected output
	for (let i = 0; i < 5; i++) {
		await t.step(`Random 32 bit integer No. ${i}`, () => {
			const num = drbg.uint32();
			assertEquals(num, uint32LEUint32[i]);
		});
	}
	// Re-initialize DRBG
	drbg = sc_drbg.newUint32LE(sha3_256, arr, CONTEXT, true);
	// Check that each generated uint64 matches expected output
	for (let i = 0; i < 5; i++) {
		await t.step(`Random 64 bit integer No. ${i}`, () => {
			const num = drbg.uint64();
			assertEquals(num, uint32LEUint64[i]);
		});
	}
});

Deno.test(`SC_DRBG 32 bit, BE byte order`, async (t) => {
	const uint32BEUint32 = [
		1063137602,
		2826121088,
		3298000299,
		2890410248,
		3294535920
	];
	const uint32BEUint64 = [
		4566141234723800237n,
		2655253991924942313n,
		11414807746746846060n,
		14120807454358857646n,
		15529248475412121348n
	];
	// Get seed elements from hex strings
	const arr = getSeedVector();
	// Create DRBG using SHA3-256, 32 bit counter, big-endian
	let drbg = sc_drbg.newUint32BE(sha3_256, arr, CONTEXT, true);
	// Check that each generated uint32 matches expected output
	for (let i = 0; i < 5; i++) {
		await t.step(`Random 32 bit integer No. ${i}`, () => {
			const num = drbg.uint32();
			assertEquals(num, uint32BEUint32[i]);
		});
	}
	// Re-initialize DRBG
	drbg = sc_drbg.newUint32BE(sha3_256, arr, CONTEXT, true);
	// Check that each generated uint64 matches expected output
	for (let i = 0; i < 5; i++) {
		await t.step(`Random 64 bit integer No. ${i}`, () => {
			const num = drbg.uint64();
			assertEquals(num, uint32BEUint64[i]);
		});
	}
});

Deno.test(`SC_DRBG 64 bit, LE byte order`, async (t) => {
	const uint64LEUint32 = [
		3513012354,
		3115741082,
		3418770424,
		1178855421,
		2303171038
	];
	const uint64LEUint64 = [
		4347230222507331714n,
		16466604991238817181n,
		12219542919680157343n,
		13248978728273083570n,
		7071113371231795053n
	];
	// Get seed elements from hex strings
	const arr = getSeedVector();
	// Create DRBG using SHA3-256, 64 bit counter, little-endian
	let drbg = sc_drbg.newUint64LE(sha3_256, arr, CONTEXT, true);
	// Check that each generated uint32 matches expected output
	for (let i = 0; i < 5; i++) {
		await t.step(`Random 32 bit integer No. ${i}`, () => {
			const num = drbg.uint32();
			assertEquals(num, uint64LEUint32[i]);
		});
	}
	// Re-initialize DRBG
	drbg = sc_drbg.newUint64LE(sha3_256, arr, CONTEXT, true);
	// Check that each generated uint64 matches expected output
	for (let i = 0; i < 5; i++) {
		await t.step(`Random 64 bit integer No. ${i}`, () => {
			const num = drbg.uint64();
			assertEquals(num, uint64LEUint64[i]);
		});
	}
});

Deno.test(`SC_DRBG 64 bit, BE byte order`, async (t) => {
	const uint64BEUint32 = [
		502628020,
		2880383839,
		3798114914,
		3862077194,
		2667019303
	];
	const uint64BEUint64 = [
		2158770911501693864n,
		57669768752051356n,
		14834690014904699227n,
		1061605113615837153n,
		17929217830921720000n
	];
	// Get seed elements from hex strings
	const arr = getSeedVector();
	// Create DRBG using SHA3-256, 64 bit counter, big-endian
	let drbg = sc_drbg.newUint64BE(sha3_256, arr, CONTEXT, true);
	// Check that each generated uint32 matches expected output
	for (let i = 0; i < 5; i++) {
		await t.step(`Random 32 bit integer No. ${i}`, () => {
			const num = drbg.uint32();
			assertEquals(num, uint64BEUint32[i]);
		});
	}
	// Re-initialize DRBG
	drbg = sc_drbg.newUint64BE(sha3_256, arr, CONTEXT, true);
	// Check that each generated uint64 matches expected output
	for (let i = 0; i < 5; i++) {
		await t.step(`Random 64 bit integer No. ${i}`, () => {
			const num = drbg.uint64();
			assertEquals(num, uint64BEUint64[i]);
		});
	}
});
