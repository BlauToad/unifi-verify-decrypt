(function () {
  function toHexLower(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function utf8Encode(str) {
    return new TextEncoder().encode(str);
  }

  function utf8Decode(bytes) {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }

  function md5Hex(input) {
    const msg = utf8Encode(input);
    const origLenBits = msg.length * 8;

    const withPadLen = (((msg.length + 8) >> 6) + 1) << 6;
    const data = new Uint8Array(withPadLen);
    data.set(msg);
    data[msg.length] = 0x80;

    const view = new DataView(data.buffer);
    view.setUint32(withPadLen - 8, origLenBits >>> 0, true);
    view.setUint32(withPadLen - 4, Math.floor(origLenBits / 0x100000000), true);

    let a0 = 0x67452301;
    let b0 = 0xefcdab89;
    let c0 = 0x98badcfe;
    let d0 = 0x10325476;

    const s = [
      7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    ];

    const K = new Uint32Array(64);
    for (let i = 0; i < 64; i++) {
      K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
    }

    const leftRotate = (x, c) => ((x << c) | (x >>> (32 - c))) >>> 0;

    for (let offset = 0; offset < data.length; offset += 64) {
      const M = new Uint32Array(16);
      for (let i = 0; i < 16; i++) {
        M[i] = view.getUint32(offset + i * 4, true);
      }

      let A = a0;
      let B = b0;
      let C = c0;
      let D = d0;

      for (let i = 0; i < 64; i++) {
        let F;
        let g;

        if (i < 16) {
          F = (B & C) | (~B & D);
          g = i;
        } else if (i < 32) {
          F = (D & B) | (~D & C);
          g = (5 * i + 1) % 16;
        } else if (i < 48) {
          F = B ^ C ^ D;
          g = (3 * i + 5) % 16;
        } else {
          F = C ^ (B | ~D);
          g = (7 * i) % 16;
        }

        F = (F + A + K[i] + M[g]) >>> 0;
        A = D;
        D = C;
        C = B;
        B = (B + leftRotate(F, s[i])) >>> 0;
      }

      a0 = (a0 + A) >>> 0;
      b0 = (b0 + B) >>> 0;
      c0 = (c0 + C) >>> 0;
      d0 = (d0 + D) >>> 0;
    }

    const out = new Uint8Array(16);
    const outView = new DataView(out.buffer);
    outView.setUint32(0, a0, true);
    outView.setUint32(4, b0, true);
    outView.setUint32(8, c0, true);
    outView.setUint32(12, d0, true);
    return toHexLower(out);
  }

  function pkcs7Unpad(bytes) {
    if (bytes.length === 0) {
      throw new Error("Decrypted output is empty.");
    }

    const padLen = bytes[bytes.length - 1];
    if (padLen < 1 || padLen > 16 || padLen > bytes.length) {
      throw new Error("Invalid PKCS7 padding.");
    }

    for (let i = bytes.length - padLen; i < bytes.length; i++) {
      if (bytes[i] !== padLen) {
        throw new Error("Invalid PKCS7 padding bytes.");
      }
    }

    return bytes.slice(0, bytes.length - padLen);
  }

  async function decryptVerifyBackup(file, password) {
    const cipherBytes = new Uint8Array(await file.arrayBuffer());

    if (cipherBytes.length === 0) {
      throw new Error("Selected file is empty.");
    }
    if (cipherBytes.length % 16 !== 0) {
      throw new Error("Ciphertext length must be a multiple of 16 bytes.");
    }

    const md5 = md5Hex(password);
    const keyMaterial = password + md5;

    if (keyMaterial.length < 16) {
      throw new Error("Password is too short to derive key material.");
    }

    const keyBytes = utf8Encode(keyMaterial.slice(0, 16));
    const ivBytes = utf8Encode(md5.slice(0, 16));

    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-CBC" },
      false,
      ["decrypt"]
    );

    const decryptedBuffer = await crypto.subtle.decrypt(
      { name: "AES-CBC", iv: ivBytes },
      cryptoKey,
      cipherBytes
    );

    const decryptedBytes = new Uint8Array(decryptedBuffer);

    let unpadded;
    try {
      unpadded = pkcs7Unpad(decryptedBytes);
    } catch {
      unpadded = decryptedBytes;
    }

    return utf8Decode(unpadded);
  }

  window.decryptVerifyBackup = decryptVerifyBackup;
})();
