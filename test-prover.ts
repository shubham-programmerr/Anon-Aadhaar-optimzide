const path = require('path');
const fs = require('fs');

// 1. Error Handling to prevent silent exits
process.on('uncaughtException', (err) => {
    console.error('🔥 CRASHED:', err);
    process.exit(1);
});

console.log("🔍 STEP 1: Checking Files...");

// 2. Define Paths
const paths = {
    sdk: path.resolve(__dirname, './packages/core/dist/index.cjs'),
    wasm: path.resolve(__dirname, './aadhaar-verifier.wasm'),
    zkey: path.resolve(__dirname, './circuit_final.zkey'),
    proverBin: "/mnt/c/Users/hp/rapidsnark/package/bin/prover"
};

// 3. Verify everything exists before starting
for (let [name, p] of Object.entries(paths)) {
    if (!fs.existsSync(p)) {
        console.error(`❌ MISSING FILE: ${name} at ${p}`);
        if (name === 'sdk') console.log("👉 Tip: Run 'yarn build' in packages/core");
        process.exit(1);
    }
    console.log(`✅ Found ${name}`);
}

// 4. Load the SDK
console.log("📦 STEP 2: Loading SDK...");
const { AnonAadhaarProver } = require(paths.sdk);

async function start() {
    console.log("🚀 STEP 3: Initializing Prover...");
    
    // We pass the paths to our local artifacts
    const prover = new AnonAadhaarProver(paths.wasm, paths.zkey, 2);

    const mockWitness = {
        qrDataPadded: { value: new Uint8Array(512) },
        qrDataPaddedLength: { value: "512" },
        delimiterIndices: { value: [0, 1, 2] },
        signature: { value: new Uint8Array(256) },
        pubKey: { value: new Uint8Array(256) },
        nullifierSeed: { value: "12345" },
        signalHash: { value: "67890" },
        revealAgeAbove18: { value: "1" },
        revealGender: { value: "0" },
        revealPinCode: { value: "0" },
        revealState: { value: "0" },
    };

    console.log("🕒 STEP 4: Calling proving() function...");
    
    try {
        // This will call the code we modified in prover.ts
        await prover.proving(mockWitness, (state: any) => {
            console.log(` -> SDK State Update: ${state}`);
        });
    } catch (e) {
        console.log("\n🏁 TEST REACHED THE END");
        console.log("Note: If you saw 'Starting Rapidsnark' above, your integration is working!");
    }
}

start();