import {
  AnonAadhaarArgs,
  AnonAadhaarProof,
  ArtifactsOrigin,
  ProverState,
} from './types'
import * as snarkjs from 'snarkjs'
import { Groth16Proof, PublicSignals } from 'snarkjs'
import localforage from 'localforage'

// ── IndexedDB artifact cache ────────────────────────────────────────────────
// Caches the WASM (~10 MB) and ZKey (~612 MB) in IndexedDB after first fetch.
// Subsequent logins load from local storage — skipping the S3 download.
const artifactCache = localforage.createInstance({
  name: 'anon-aadhaar-artifacts',
})

async function fetchWithCache(
  url: string,
  cacheKey: string
): Promise<Uint8Array> {
  // 1. Try IndexedDB cache first
  const cached = await artifactCache.getItem<Uint8Array>(cacheKey)
  if (cached) {
    console.log(
      `💾 [Cache HIT] Loaded ${cacheKey} from IndexedDB (${(
        cached.byteLength /
        1024 /
        1024
      ).toFixed(1)} MB)`
    )
    return cached
  }

  // 2. Not cached — fetch from network
  console.log(`🌍 [Cache MISS] Fetching ${cacheKey} from network...`)
  const res = await fetch(url)
  if (!res.ok) throw new Error(`Failed to fetch ${url}: HTTP ${res.status}`)
  const buf = new Uint8Array(await res.arrayBuffer())

  // 3. Store in IndexedDB asynchronously (don't block proving)
  artifactCache
    .setItem(cacheKey, buf)
    .then(() => {
      console.log(
        `✅ [Cached] ${cacheKey} saved to IndexedDB (${(
          buf.byteLength /
          1024 /
          1024
        ).toFixed(1)} MB)`
      )
    })
    .catch((e: any) =>
      console.warn('⚠️ Cache write failed (storage full?):', e.message)
    )

  return buf
}

type Witness = AnonAadhaarArgs

// Safe environment detection — works in both browser and Node.js
const isNodeEnv =
  typeof process !== 'undefined' &&
  process.versions != null &&
  process.versions.node != null

export interface ProverInferace {
  proving(
    witness: Witness,
    updateState?: (state: ProverState) => void
  ): Promise<AnonAadhaarProof>
}

export class AnonAadhaarProver implements ProverInferace {
  wasm: any
  zkey: any
  proverType: ArtifactsOrigin

  constructor(wasmURL: string, zkey: string, proverType: ArtifactsOrigin) {
    this.proverType = proverType
    this.wasm = wasmURL
    this.zkey = zkey
  }

  async proving(
    witness: Witness,
    updateState?: (state: ProverState) => void
  ): Promise<AnonAadhaarProof> {
    let finalProof: Groth16Proof | null = null
    let finalPublicSignals: PublicSignals | null = null

    // --- Prepare circuit inputs (shared by both paths) ---
    const input = {
      qrDataPadded: witness.qrDataPadded.value!,
      qrDataPaddedLength: witness.qrDataPaddedLength.value!,
      delimiterIndices: witness.delimiterIndices.value!,
      signature: witness.signature.value!,
      pubKey: witness.pubKey.value!,
      nullifierSeed: witness.nullifierSeed.value!,
      signalHash: witness.signalHash.value!,
      revealAgeAbove18: witness.revealAgeAbove18.value!,
      revealGender: witness.revealGender.value!,
      revealPinCode: witness.revealPinCode.value!,
      revealState: witness.revealState.value!,
    }

    // ─── PATH A: Node.js + Rapidsnark C++ ──────────────────────────────────────
    // Only runs when:  proverType === local  AND  we are actually in Node.js
    // Node built-ins (fs, path, child_process) are dynamically imported here so
    // webpack/Turbopack never bundles them into the browser chunk.
    if (this.proverType === ArtifactsOrigin.local && isNodeEnv) {
      console.log('🚀 [Rapidsnark] Starting C++ Proving Engine (Node.js)...')

      const fs = await import('fs')
      const path = await import('path')
      const { execSync } = await import('child_process')

      let wasmBuffer: Buffer
      let zkeyPath: string

      // --- Load artifacts from disk ---
      try {
        if (updateState) updateState(ProverState.FetchingWasm)

        const wasmPath = path.resolve(process.cwd(), 'aadhaar-verifier.wasm')
        zkeyPath = path.resolve(process.cwd(), 'circuit_final.zkey')

        console.log(`🔍 Looking for WASM at: ${wasmPath}`)

        if (!fs.existsSync(wasmPath)) {
          throw new Error(`WASM file not found at ${wasmPath}`)
        }

        wasmBuffer = fs.readFileSync(wasmPath)
        console.log(`📦 WASM Loaded. Size: ${wasmBuffer.length} bytes`)

        if (wasmBuffer.length === 0) {
          throw new Error(
            'WASM file is empty (0 bytes). Please check the file on disk.'
          )
        }

        if (updateState) updateState(ProverState.FetchingZkey)
      } catch (e: any) {
        console.error('❌ Artifact Load Failure:', e.message)
        throw new Error(`[Prover Setup]: ${e.message}`)
      }

      // --- Generate witness + run Rapidsnark ---
      const witnessPath = path.join(process.cwd(), 'witness.wtns')
      const proofPath = path.join(process.cwd(), 'proof.json')
      const publicPath = path.join(process.cwd(), 'public.json')
      const proverBin = '/mnt/c/Users/hp/rapidsnark/package/bin/prover'

      try {
        if (updateState) updateState(ProverState.Proving)

        console.log('⏳ Generating Witness (WASM)...')
        await (snarkjs.groth16 as any).wtns.calculate(
          input,
          wasmBuffer!,
          witnessPath
        )

        console.log('🛠️  Invoking Rapidsnark C++ binary...')
        execSync(
          `"${proverBin}" "${zkeyPath!}" "${witnessPath}" "${proofPath}" "${publicPath}"`,
          { stdio: 'pipe' }
        )

        if (fs.existsSync(proofPath) && fs.existsSync(publicPath)) {
          finalProof = JSON.parse(fs.readFileSync(proofPath, 'utf8'))
          finalPublicSignals = JSON.parse(fs.readFileSync(publicPath, 'utf8'))
          console.log('✅ Rapidsnark proof generated successfully!')
        }

        // Cleanup temp files
        ;[witnessPath, proofPath, publicPath].forEach(p => {
          try {
            if (fs.existsSync(p)) fs.unlinkSync(p)
          } catch {}
        })
      } catch (e: any) {
        const errorMsg = e.stderr ? e.stderr.toString() : e.message
        console.error('❌ RAPIDSNARK EXECUTION FAILED:', errorMsg)
        try {
          if (fs.existsSync(witnessPath)) fs.unlinkSync(witnessPath)
        } catch {}
        throw new Error(`[Rapidsnark]: ${errorMsg}`)
      }

      // ─── PATH B: Browser / server ──────────────────────────────────────────────
      // Uses snarkjs WASM fullProve with IndexedDB artifact caching.
      // First login: downloads WASM + ZKey from S3, saves to IndexedDB.
      // Repeat logins: loads directly from IndexedDB — skips 612 MB download.
    } else {
      console.log('🌐 [Browser] snarkjs WASM fullProve with IndexedDB cache...')

      try {
        // ── Step 1: Load WASM (cached after first fetch) ──
        if (updateState) updateState(ProverState.FetchingWasm)
        const wasmUrl = typeof this.wasm === 'string' ? this.wasm : null
        let wasmData: Uint8Array

        if (wasmUrl) {
          wasmData = await fetchWithCache(wasmUrl, 'wasm-v2')
        } else {
          wasmData =
            this.wasm instanceof Uint8Array
              ? this.wasm
              : new Uint8Array(this.wasm)
        }
        console.log(
          `📦 WASM ready: ${(wasmData.byteLength / 1024 / 1024).toFixed(1)} MB`
        )

        // ── Step 2: Load ZKey (cached after first fetch — saves 612 MB re-download) ──
        if (updateState) updateState(ProverState.FetchingZkey)
        const zkeyUrl = typeof this.zkey === 'string' ? this.zkey : null
        let zkeyData: Uint8Array

        if (zkeyUrl) {
          zkeyData = await fetchWithCache(zkeyUrl, 'zkey-v2')
        } else {
          zkeyData =
            this.zkey instanceof Uint8Array
              ? this.zkey
              : new Uint8Array(this.zkey)
        }
        console.log(
          `📦 ZKey ready: ${(zkeyData.byteLength / 1024 / 1024).toFixed(1)} MB`
        )

        // ── Step 3: Generate ZK Proof ──
        if (updateState) updateState(ProverState.Proving)
        console.log('⚙️  Running groth16.fullProve (WASM computation)...')

        const result = await snarkjs.groth16.fullProve(
          input,
          wasmData,
          zkeyData
        )
        finalProof = result.proof
        finalPublicSignals = result.publicSignals

        console.log('✅ snarkjs WASM proof generated!')
      } catch (e: any) {
        console.error('❌ Browser proving failed:', e.message)
        throw new Error(`[Prover Browser]: ${e.message}`)
      }
    }

    // --- Final Guard ---
    if (!finalProof || !finalPublicSignals) {
      throw new Error('Proving failed: No result produced.')
    }

    if (updateState) updateState(ProverState.Completed)

    return {
      groth16Proof: finalProof,
      pubkeyHash: finalPublicSignals[0],
      timestamp: finalPublicSignals[2],
      nullifierSeed: witness.nullifierSeed.value!,
      nullifier: finalPublicSignals[1],
      signalHash: witness.signalHash.value!,
      ageAbove18: finalPublicSignals[3],
      gender: finalPublicSignals[4],
      pincode: finalPublicSignals[5],
      state: finalPublicSignals[6],
    }
  }
}
