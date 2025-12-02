import { build, emptyDir } from "jsr:@deno/dnt@0.42.3";

await emptyDir("./npm");

await build({
	entryPoints: [
		"./src/mod.ts",
		{ name: "./utils", path: "./src/utils.ts" },
	],
	outDir: "./npm",
	shims: {
		deno: true
	},
	test: false,
	package: {
		// package.json properties
		name: Deno.args[0],
		version: Deno.args[1],
		description: "Subset Counter-Based Pseudorandom Number Generator.",
		license: "MIT",
		homepage: "https://github.com/jacobhaap/ts-sc_drbg/#readme",
		repository: {
			type: "git",
			url: "git+https://gitlab.com/jacobhaap/ts-sc_drbg.git"
		},
		bugs: {
			url: "https://github.com/jacobhaap/ts-sc_drbg/issues"
		},
		author: {
			name: "Jacob V. B. Haap",
			url: "https://iacobus.xyz/"
		},
		keywords: [
			"crypto",
			"prng",
			"drbg"
		]
	},
	postBuild() {
		// steps to run after building and before running the tests
		Deno.copyFileSync("LICENSE", "npm/LICENSE");
		Deno.copyFileSync("README.md", "npm/README.md");
	}
});
