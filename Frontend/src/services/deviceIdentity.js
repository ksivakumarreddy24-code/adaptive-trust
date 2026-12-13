
const DATABASE_NAME = 'adaptivetrust-browser-identity'
const STORE_NAME = 'device-identities'

// Keep this browser's private device key in IndexedDB for later challenge signing.
function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE_NAME, 1)

    request.onupgradeneeded = () => {
      const database = request.result

      if (!database.objectStoreNames.contains(STORE_NAME)) {
        database.createObjectStore(STORE_NAME, { keyPath: 'id' })
      }
    }

    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(
      request.error || new Error('Could not open secure browser storage.')
    )
  })
}

async function getIdentity(id) {
  const database = await openDatabase()

  return new Promise((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, 'readonly')
    const request = transaction.objectStore(STORE_NAME).get(id)

    request.onsuccess = () => {
      database.close()
      resolve(request.result || null)
    }

    request.onerror = () => {
      database.close()
      reject(request.error)
    }
  })
}

async function saveIdentity(identity) {
  const database = await openDatabase()

  return new Promise((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, 'readwrite')

    transaction.objectStore(STORE_NAME).put(identity)

    transaction.oncomplete = () => {
      database.close()
      resolve()
    }

    transaction.onerror = () => {
      database.close()
      reject(transaction.error)
    }

    transaction.onabort = () => {
      database.close()
      reject(transaction.error || new Error('Identity storage failed.'))
    }
  })
}

export async function getOrCreateBrowserIdentity(id) {
  if (!globalThis.crypto?.subtle || !globalThis.indexedDB) {
    throw new Error(
      'Secure browser storage is unavailable. Use a supported browser on HTTPS or localhost.'
    )
  }

  const existing = await getIdentity(id)

  if (existing?.privateKey && existing?.publicKey) {
    return existing
  }

  let keyPair

  try {
    keyPair = await crypto.subtle.generateKey(
      { name: 'Ed25519' },
      false,
      ['sign', 'verify']
    )
  } catch {
    throw new Error(
      'This browser does not support Ed25519 key generation through Web Crypto.'
    )
  }

  const publicBytes = new Uint8Array(
    await crypto.subtle.exportKey('raw', keyPair.publicKey)
  )

  let binary = ''

  for (const byte of publicBytes) {
    binary += String.fromCharCode(byte)
  }

  const identity = {
    id,
    privateKey: keyPair.privateKey,
    publicKey: btoa(binary),
    deviceId: null,
  }

  // Store the non-extractable private CryptoKey locally.
  await saveIdentity(identity)

  return identity
}

export async function saveBrowserDeviceId(id, deviceId) {
  const identity = await getIdentity(id)

  if (!identity) {
    throw new Error('Browser identity was not found.')
  }

  await saveIdentity({
    ...identity,
    deviceId,
  })
}

// Return an already-enrolled browser identity. Login must never silently
// generate a replacement key because its public key would not match the
// registered device record.

export async function getBrowserIdentity(id, expectedDeviceId = null) {
  const identity = await getIdentity(id)

  if (!identity?.privateKey || !identity?.publicKey || !identity?.deviceId) {
    throw new Error(
      'This browser has no enrolled device key. Register this browser and wait for administrator approval.'
    )
  }

  // If an expected device ID is supplied, enforce an exact match.
  if (expectedDeviceId && identity.deviceId !== expectedDeviceId) {
    throw new Error(
      'The saved browser identity does not match the expected device ID. Re-enrol this browser or check the device ID.'
    )
  }

  return identity
}


export async function signBrowserChallenge(id, expectedDeviceId, nonce) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Secure browser cryptography is unavailable. Use a supported browser on HTTPS or localhost.')
  }

  const identity = await getBrowserIdentity(id, expectedDeviceId)
  const signatureBytes = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'Ed25519' },
      identity.privateKey,
      new TextEncoder().encode(nonce)
    )
  )

  let binary = ''
  for (const byte of signatureBytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

// Bind an invitation-created key pair to the same organisation/email identity
// used by the normal hospital login flow. The private CryptoKey remains local.
export async function saveBrowserIdentity(id, identity, deviceId) {
  if (!identity?.privateKey || !identity?.publicKey || !deviceId) {
    throw new Error('The invited browser identity could not be saved.');
  }
  await saveIdentity({ id, privateKey: identity.privateKey, publicKey: identity.publicKey, deviceId });
}
