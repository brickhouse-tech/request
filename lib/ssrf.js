'use strict'

var dns = require('dns')
var net = require('net')
var url = require('url')

/**
 * Check if an IP address falls within private/internal ranges.
 * Blocks: loopback, private RFC1918, link-local, metadata endpoints.
 *
 * @param {string} ip - The IP address to check
 * @returns {boolean} true if the IP is private/internal
 */
function isPrivateIP (ip) {
  // IPv4 checks
  if (net.isIPv4(ip)) {
    var parts = ip.split('.').map(Number)

    // Loopback: 127.0.0.0/8
    if (parts[0] === 127) return true

    // Private: 10.0.0.0/8
    if (parts[0] === 10) return true

    // Private: 172.16.0.0/12
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true

    // Private: 192.168.0.0/16
    if (parts[0] === 192 && parts[1] === 168) return true

    // Link-local / cloud metadata: 169.254.0.0/16
    if (parts[0] === 169 && parts[1] === 254) return true

    // Current network: 0.0.0.0/8
    if (parts[0] === 0) return true

    return false
  }

  // IPv6 checks
  if (net.isIPv6(ip)) {
    var normalized = ip.toLowerCase()

    // Loopback: ::1
    if (normalized === '::1') return true

    // Unique local addresses: fd00::/8 (and fc00::/7)
    if (normalized.indexOf('fc') === 0 || normalized.indexOf('fd') === 0) return true

    // Link-local: fe80::/10
    if (normalized.indexOf('fe80') === 0) return true

    // IPv4-mapped IPv6: ::ffff:x.x.x.x
    var v4mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(normalized)
    if (v4mapped) {
      return isPrivateIP(v4mapped[1])
    }

    // Unspecified address
    if (normalized === '::') return true

    return false
  }

  return false
}

/**
 * Validate a URL's hostname against SSRF by resolving it via DNS
 * and checking if the resolved IP is private/internal.
 *
 * @param {string|object} uri - URL string or parsed URL object
 * @param {function} callback - callback(err) where err is set if SSRF detected
 */
function validateUri (uri, callback) {
  var parsed = typeof uri === 'string' ? url.parse(uri) : uri
  var hostname = parsed.hostname

  if (!hostname) {
    return callback(null)
  }

  // If the hostname is already an IP, check directly
  if (net.isIP(hostname)) {
    if (isPrivateIP(hostname)) {
      return callback(new Error(
        'SSRF protection: request to private/internal IP ' + hostname + ' is blocked. ' +
        'Set { allowPrivateIPs: true } to override.'
      ))
    }
    return callback(null)
  }

  // Resolve hostname to IP and check
  dns.lookup(hostname, function (err, address) {
    if (err) {
      // Let the normal request error handling deal with DNS failures
      return callback(null)
    }
    if (isPrivateIP(address)) {
      return callback(new Error(
        'SSRF protection: ' + hostname + ' resolves to private/internal IP ' + address + '. ' +
        'Set { allowPrivateIPs: true } to override.'
      ))
    }
    return callback(null)
  })
}

exports.isPrivateIP = isPrivateIP
exports.validateUri = validateUri
