import { Buffer } from 'node:buffer';
import crypto from 'node:crypto';
import { LicenseType, Widevine } from 'widevine';

// --- workaround: workerd's publicEncrypt rejects KeyObject instances ---
const _originalPublicEncrypt = crypto.publicEncrypt.bind(crypto);

function isKeyObject(k) {
  if (!k || typeof k !== 'object') return false;
  if (k instanceof crypto.KeyObject) return true;
  // Duck-typing fallback in case instanceof fails across module boundaries
  return typeof k.export === 'function' && typeof k.type === 'string';
}

function toPem(k) {
  return k.export({ type: 'spki', format: 'pem' });
}

crypto.publicEncrypt = function publicEncrypt(key, buffer) {
  // Call form: publicEncrypt({ key: KeyObject, ...options }, buffer)
  if (key && typeof key === 'object' && !Buffer.isBuffer(key) && isKeyObject(key.key)) {
    return _originalPublicEncrypt({ ...key, key: toPem(key.key) }, buffer);
  }
  // Call form: publicEncrypt(KeyObject, buffer)
  if (isKeyObject(key)) {
    return _originalPublicEncrypt(toPem(key), buffer);
  }
  return _originalPublicEncrypt(key, buffer);
};
// -------------------------------------------------------------------

const WVD_BASE64 = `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SWmCVo6E9jvbxZF9mVEzh8wALEnj51a1e2oYlnhd5y33N6rIuPZvTlsH8+lTMEqnjY05d2G/cGswEeLe+zkh7a5HcvYf+YSwEHkGyTpE5W26JmjaYHo+bmkj+cqnsIYR6e5hwzzGiKrX9fJyLBs9Oj3IM8ovmziKmbg6+jNTrPvQgSLbhfj2b5YIR8DuCM9beMziXRq0BQquAggBEhAX3Lwn0RNB1JcTVEKhiNqmGI+JgJEFIo4CMIIBCgKCAQEA0hrddUnSdIs0lFJqnD+4bHk3a76MiFb2AbjRBGH3esxzMbEN6/NlEgBWzbVmLSWQe3TxI4Lw9KDKR17qlWKBXGIo9vaYraJ4ediJDyotlqdG3e9TFjAcADUZwqIlA1RnQWn92kHOFNPFK+p6IDhFFQEtWVKziqGeFehWPMeqqBwhIogKo3CmT+ojxT+4OsPbV1MhRzCjSeB/ZL8yvn6tMNAmEq8RC7RPsI4dMIFzsyfvZNQMQWOVQrLRpzyYpmB+xsaDtROlhHBRQQbvh64ee5xpW5OhBN90N7/EFneJdIpD7SCPLB+nEHk8aIiF6ucyqL/fW0I7I9dbiPwK3I+9tQIDAQABKN0iEoADctL7iAmLo7hba0NU4Ddn2+LXckZj+wpiq/dwTqkQ4B8iE0nuFtAVLHaThAUM54UgZowGzP09eJrz62n/FjYVzWCRaf2+LhWgKdNK0mBWJbyBhEydHizgUZA583ma2u+GZB4gsDPcFt8uW5oaKkF7i7O3pNmtGpk2dEhYfaE93gWj7Z1i+kIHiXO0qkAmPXv6I/EHLpTN8yP6RfeECII+VcT0xccjgZz0TObZjlDATsJNk7GquId7kQi5yjkTCOGjZF67Dnysu0C1RRVg7XmUIYc7+1q7kX+mDbnHfLhgavfjFCYm9epA5cuKoInY59apNhk1xCakRQ6ovC5XKQ078KCWKZHSqRt1L8gMPn5OVQM9cclLMlMHpogV8CZEj1aidBzr78GOjBQvX2K/qmeikVF93pgtjNWp3249Opm4BvbWCZE1jFvncRfU8xaPM0jpoEhTn4kvTXgxUseoCVIkqla3jFz3vRqxsXnAwNEePDushMFBoAGRMh46zBckLmg8GhcKDGNvbXBhbnlfbmFtZRIHQW1sb2dpYxoSCgptb2RlbF9uYW1lEgRNQk9YGiAKEWFyY2hpdGVjdHVyZV9uYW1lEgthcm1lYWJpLXY3YRoTCgtkZXZpY2VfbmFtZRIEcDI4MhoUCgxwcm9kdWN0X25hbWUSBHAyODIaRAoKYnVpbGRfaW5mbxI2QW1sb2dpYy9wMjgyL3AyODI6Ny4xLjIvTkhHNDdMLzIwMjEwOTE3OnVzZXIvdGVzdC1rZXlzGi0KCWRldmljZV9pZBIgQlBFe0hoT2FFTG9VUkx2SlJsV09XSnhWb252bmt3SgAaJgoUd2lkZXZpbmVfY2RtX3ZlcnNpb24SDnY0LjEuMC1hbmRyb2lkGiQKH29lbV9jcnlwdG9fc2VjdXJpdHlfcGF0Y2hfbGV2ZWwSATAyCBABIAAoCzAA`;
const WVD_BUFFER = Buffer.from(WVD_BASE64, 'base64');

export default {
  async fetch(request, env, ctx) {
    if (request.method !== 'POST') {
      return new Response('Method Not Allowed', { status: 405 });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: 'Invalid JSON body' }, 400);
    }

    const { pssh: psshBase64, licenseUrl } = body;
    if (!psshBase64 || !licenseUrl) {
      return json({ error: 'Missing required fields: pssh, licenseUrl' }, 400);
    }

    try {
      const device = Widevine.initWVD(WVD_BUFFER);
      const pssh = Buffer.from(psshBase64, 'base64');
      const session = device.createSession(pssh, LicenseType.STREAMING);

      const certRes = await fetch(licenseUrl, {
        method: 'POST',
        body: session.getServiceCertificateChallenge(),
      });
      if (certRes.ok) {
        const certBuf = Buffer.from(await certRes.arrayBuffer());
        session.setServiceCertificateFromMessage(certBuf);
      }

      const licenseRes = await fetch(licenseUrl, {
        method: 'POST',
        body: session.generateChallenge(),
      });

      if (!licenseRes.ok) {
        const errText = await licenseRes.text().catch(() => '');
        return json(
          { success: false, status: licenseRes.status, error: errText },
          502
        );
      }

      const licenseBuf = Buffer.from(await licenseRes.arrayBuffer());
      const keys = session.parseLicense(licenseBuf);

      return json({
        success: keys.length > 0,
        keys: keys.map((k) => ({
          ...k,
          key: k.key ? Buffer.from(k.key).toString('hex') : undefined,
          kid: k.kid ? Buffer.from(k.kid).toString('hex') : undefined,
        })),
      });
    } catch (err) {
      return json({ success: false, error: err.message }, 500);
    }
  },
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}
