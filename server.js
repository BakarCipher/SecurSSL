const express = require('express');
const tls = require('tls');
const { X509Certificate } = require('crypto');
const path = require('path');
const dns = require('node:dns');
const { BlockList } = require('node:net');

const app = express();
const PORT = process.env.PORT || 3000;

app.disable('x-powered-by');
app.set('query parser', 'simple');

// Serve only the files used by the browser.
for (const file of ['index.html', 'style.css', 'script.js']) {
  app.get('/' + file, (req, res) => res.sendFile(path.join(__dirname, file)));
}

const blocked = new BlockList();
for (const [address, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 3]
]) {
  blocked.addSubnet(address, prefix, 'ipv4');
}
for (const [address, prefix] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]
]) {
  blocked.addSubnet(address, prefix, 'ipv6');
}
const globalIPv6 = new BlockList();
globalIPv6.addSubnet('2000::', 3, 'ipv6');

function lookupPublicAddress(host, options, callback) {
  dns.lookup(host, { family: options.family, all: true }, (error, addresses) => {
    if (error) return callback(error);
    const publicAddresses = addresses.filter(({ address, family }) => {
      if (family === 4) return !blocked.check(address, 'ipv4');
      return family === 6 && globalIPv6.check(address, 'ipv6') &&
        !blocked.check(address, 'ipv6');
    });
    if (!publicAddresses.length) {
      return callback(Object.assign(new Error('The hostname must resolve to a public IP address.'), {
        code: 'NON_PUBLIC_ADDRESS'
      }));
    }
    // Pass the checked addresses directly to the socket to avoid a second lookup.
    if (options.all) return callback(null, publicAddresses);
    const { address, family } = publicAddresses[0];
    callback(null, address, family);
  });
}

// Helper function to connect via TLS and fetch certificate details
function checkSSL(domain) {
  return new Promise((resolve, reject) => {
    let completed = false;

    // Remove protocol and paths to isolate hostname
    let cleanDomain = domain.trim();
    if (cleanDomain.includes('://')) {
      cleanDomain = cleanDomain.substring(cleanDomain.indexOf('://') + 3);
    }
    cleanDomain = cleanDomain.split('/')[0].split(':')[0];

    // Basic domain validation
    const domainRegex = /^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$/i;
    if (cleanDomain.length > 253 || !domainRegex.test(cleanDomain) ||
        cleanDomain.split('.').some(label => label.length > 63)) {
      return reject(Object.assign(new Error('Enter a valid public domain name (e.g., example.com).'), {
        code: 'INVALID_DOMAIN'
      }));
    }

    const socket = tls.connect({
      host: cleanDomain,
      port: 443,
      servername: cleanDomain, // SNI support
      lookup: lookupPublicAddress,
      rejectUnauthorized: false // Allow connection to expired/untrusted certificates
    }, () => {
      if (completed) return;
      completed = true;

      const cert = socket.getPeerCertificate(true);
      const protocol = socket.getProtocol();
      const cipherInfo = socket.getCipher();

      const authorized = socket.authorized;
      const authorizationError = socket.authorizationError;

      socket.end();

      if (!cert || Object.keys(cert).length === 0) {
        return reject(new Error('No SSL/TLS certificate details received from the server.'));
      }

      try {
        let x509 = null;
        if (cert.raw) {
          x509 = new X509Certificate(cert.raw);
        }

        // Format dates
        const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
        const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
        
        // Calculate days remaining
        let daysRemaining = 0;
        let status = 'Expired';
        
        if (validTo) {
          const now = new Date();
          const timeDiff = validTo.getTime() - now.getTime();
          daysRemaining = Math.ceil(timeDiff / (1000 * 3600 * 24));
          
          if (daysRemaining > 30) {
            status = 'Valid';
          } else if (daysRemaining > 0) {
            status = 'Expiring Soon';
          } else {
            status = 'Expired';
          }
        }

        // Parse signature algorithm
        const signatureAlgorithm = x509?.signatureAlgorithm || 'Unknown';

        // Parse Public Key Info
        let publicKeyInfo = 'Unknown';
        if (x509 && x509.publicKey) {
          const type = x509.publicKey.asymmetricKeyType;
          const details = x509.publicKey.asymmetricKeyDetails;
          if (type === 'rsa') {
            publicKeyInfo = `RSA (${details.modulusLength} bits)`;
          } else if (type === 'ec') {
            publicKeyInfo = `ECDSA (Curve: ${details.namedCurve})`;
          } else {
            publicKeyInfo = `${type.toUpperCase()} (${cert.bits || 'Unknown'} bits)`;
          }
        } else if (cert.bits) {
          publicKeyInfo = `Key Size: ${cert.bits} bits`;
        }

        // Extract Common Name (CN)
        const commonName = cert.subject ? cert.subject.CN : cleanDomain;

        // Build response object
        resolve({
          success: true,
          domain: cleanDomain,
          commonName: commonName || 'N/A',
          issuer: cert.issuer ? (cert.issuer.CN || cert.issuer.O || 'Unknown Issuer') : 'Unknown',
          issuerRaw: cert.issuer ? Object.entries(cert.issuer).map(([k, v]) => `${k}=${v}`).join(', ') : 'Unknown',
          subject: cert.subject ? Object.entries(cert.subject).map(([k, v]) => `${k}=${v}`).join(', ') : 'Unknown',
          validFrom: validFrom ? validFrom.toISOString() : null,
          validTo: validTo ? validTo.toISOString() : null,
          daysRemaining: daysRemaining,
          status: status,
          signatureAlgorithm: signatureAlgorithm,
          publicKeyInfo: publicKeyInfo,
          tlsVersion: protocol || 'N/A',
          cipher: cipherInfo ? cipherInfo.name : 'N/A',
          authorized: authorized,
          errorReason: authorized ? null : (authorizationError || 'Untrusted certificate')
        });

      } catch (err) {
        reject(new Error(`Failed to parse SSL certificate: ${err.message}`));
      }
    });

    // Timeout handling
    socket.setTimeout(8000);
    socket.on('timeout', () => {
      if (completed) return;
      completed = true;
      socket.destroy();
      reject(new Error('Connection timed out. The server did not respond on port 443.'));
    });

    // Error handling
    socket.on('error', (err) => {
      if (completed) return;
      completed = true;
      socket.destroy();

      let friendlyMessage = 'Failed to connect to host.';
      if (err.code === 'NON_PUBLIC_ADDRESS') {
        return reject(err);
      } else if (err.code === 'ENOTFOUND') {
        friendlyMessage = `DNS resolution failed. The domain "${cleanDomain}" does not exist or is unreachable.`;
      } else if (err.code === 'ECONNREFUSED') {
        friendlyMessage = 'Connection refused on port 443. The server might not support HTTPS or SSL/TLS.';
      } else if (err.code === 'ETIMEDOUT') {
        friendlyMessage = 'Connection timed out while trying to reach the server on port 443.';
      } else {
        friendlyMessage = 'The TLS connection failed.';
      }
      reject(new Error(friendlyMessage));
    });
  });
}

// API endpoint to check SSL certificate
app.get('/api/check-ssl', async (req, res) => {
  const { domain } = req.query;

  if (typeof domain !== 'string' || !domain.trim() || domain.length > 2048) {
    return res.status(400).json({
      success: false,
      error: 'Please provide a valid domain name.'
    });
  }

  try {
    const result = await checkSSL(domain);
    res.json(result);
  } catch (error) {
    const invalidTarget = ['INVALID_DOMAIN', 'NON_PUBLIC_ADDRESS'].includes(error.code);
    res.status(invalidTarget ? 400 : 500).json({
      success: false,
      error: error.message
    });
  }
});

// Serve index.html for root path (fallback)
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Start Express server
app.listen(PORT, () => {
  console.log(`SSL Certificate Checker server running on http://localhost:${PORT}`);
});
