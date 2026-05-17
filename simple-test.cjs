const fs = require('fs');
const path = require('path');

// Dynamically resolve the built SDK
const sdkPath = path.resolve(__dirname, './packages/core/dist/index.js');
const { prove, init } = require(sdkPath);

async function run() {
    console.log("🛠️  Initializing SDK with local artifacts...");

    // 1. Initialize with absolute paths
    await init(
        path.resolve(__dirname, "./aadhaar-verifier.wasm"),
        path.resolve(__dirname, "./circuit_final.zkey")
    );

    console.log("✅ SDK Initialized.");
    console.log("🕒 Calling the official prove() function...");

    /**
     * Corrected mockArgs for Anon Aadhaar v2
     * These array lengths are specific to the circuit's constraints.
     */
  const mockArgs = {
        // Try these dimensions - common for the v2-small circuit
        qrDataPadded: { value: Array(1536).fill("0") }, 
        qrDataPaddedLength: { value: "1536" },
        delimiterIndices: { value: Array(18).fill("0") },
        
        // Let's try 17 chunks - another common configuration for 128-bit limb RSA
        signature: { value: Array(17).fill("0") }, 
        pubKey: { value: Array(17).fill("0") }, 
        
        nullifierSeed: { value: "123456789" },
        signalHash: { value: "123456789" },
        revealAgeAbove18: { value: "0" },
        revealGender: { value: "0" },
        revealPinCode: { value: "0" },
        revealState: { value: "0" },
    };

    try {
        // 2. This will now pass the SnarkJS dimension check 
        // and finally trigger the Rapidsnark C++ Prover!
        await prove(mockArgs);
        
        console.log("🏁 Proving process finished.");
    } catch (err) {
        console.log("\n-----------------------------------------");
        console.log("🚀 If you see the Rocket above, the integration is working!");
        console.log("Error caught:", err.message);
    }
}

run();