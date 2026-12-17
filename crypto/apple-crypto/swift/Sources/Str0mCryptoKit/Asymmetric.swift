import CryptoKit
import Foundation

private enum AgreementKey {
    case x25519(Curve25519.KeyAgreement.PrivateKey)
    case p256(P256.KeyAgreement.PrivateKey)
    case p384(P384.KeyAgreement.PrivateKey)

    var publicKey: Data {
        switch self {
        case .x25519(let key): return key.publicKey.rawRepresentation
        case .p256(let key): return key.publicKey.x963Representation
        case .p384(let key): return key.publicKey.x963Representation
        }
    }

    func sharedSecret(_ peer: UnsafeRawBufferPointer) throws -> SharedSecret {
        switch self {
        case .x25519(let key):
            return try key.sharedSecretFromKeyAgreement(
                with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer))
        case .p256(let key):
            return try key.sharedSecretFromKeyAgreement(
                with: P256.KeyAgreement.PublicKey(x963Representation: peer))
        case .p384(let key):
            return try key.sharedSecretFromKeyAgreement(
                with: P384.KeyAgreement.PublicKey(x963Representation: peer))
        }
    }
}

private final class AgreementContext {
    let key: AgreementKey
    init(_ key: AgreementKey) { self.key = key }
}

// The group selects a fixed public-key size, checked by the Rust wrapper.
@_cdecl("str0m_cryptokit_agreement_new")
public func agreementNew(_ group: Int32, _ output: UnsafeMutablePointer<UInt8>)
    -> UnsafeMutableRawPointer?
{
    let key: AgreementKey
    switch group {
    case 29: key = .x25519(Curve25519.KeyAgreement.PrivateKey())
    case 23: key = .p256(P256.KeyAgreement.PrivateKey())
    case 24: key = .p384(P384.KeyAgreement.PrivateKey())
    default: return nil
    }
    let publicKey = key.publicKey
    publicKey.copyBytes(to: output, count: publicKey.count)
    return Unmanaged.passRetained(AgreementContext(key)).toOpaque()
}

@_cdecl("str0m_cryptokit_agreement_free")
public func agreementFree(_ context: UnsafeMutableRawPointer) {
    Unmanaged<AgreementContext>.fromOpaque(context).release()
}

@_cdecl("str0m_cryptokit_agreement_complete")
public func agreementComplete(
    _ context: UnsafeMutableRawPointer, _ peer: UnsafeRawPointer, _ count: Int,
    _ output: UnsafeMutableRawPointer
) -> Int32 {
    do {
        let key = Unmanaged<AgreementContext>.fromOpaque(context).takeUnretainedValue().key
        let secret = try key.sharedSecret(UnsafeRawBufferPointer(start: peer, count: count))
        secret.withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: $0.count)
        }
        return 0
    } catch {
        return 1
    }
}

private enum SigningKey {
    case p256(P256.Signing.PrivateKey)
    case p384(P384.Signing.PrivateKey)

    var publicKey: Data {
        switch self {
        case .p256(let key): return key.publicKey.x963Representation
        case .p384(let key): return key.publicKey.x963Representation
        }
    }

    var scalar: Data {
        switch self {
        case .p256(let key): return key.rawRepresentation
        case .p384(let key): return key.rawRepresentation
        }
    }

    func signature(_ data: UnsafeRawBufferPointer) throws -> Data {
        switch self {
        case .p256(let key): return try key.signature(for: data).derRepresentation
        case .p384(let key): return try key.signature(for: data).derRepresentation
        }
    }
}

private final class SigningContext {
    let key: SigningKey
    init(_ key: SigningKey) { self.key = key }
}

// An empty scalar requests generation; otherwise import the SEC1 private scalar.
@_cdecl("str0m_cryptokit_signing_new")
public func signingNew(
    _ group: Int32, _ scalar: UnsafeRawPointer, _ count: Int
) -> UnsafeMutableRawPointer? {
    do {
        let bytes = UnsafeRawBufferPointer(start: scalar, count: count)
        let key: SigningKey
        switch group {
        case 23:
            key = .p256(try count == 0 ? P256.Signing.PrivateKey()
                : P256.Signing.PrivateKey(rawRepresentation: bytes))
        case 24:
            key = .p384(try count == 0 ? P384.Signing.PrivateKey()
                : P384.Signing.PrivateKey(rawRepresentation: bytes))
        default: return nil
        }
        return Unmanaged.passRetained(SigningContext(key)).toOpaque()
    } catch {
        return nil
    }
}

@_cdecl("str0m_cryptokit_signing_free")
public func signingFree(_ context: UnsafeMutableRawPointer) {
    Unmanaged<SigningContext>.fromOpaque(context).release()
}

@_cdecl("str0m_cryptokit_signing_export")
public func signingExport(
    _ context: UnsafeMutableRawPointer, _ scalar: UnsafeMutablePointer<UInt8>,
    _ publicKey: UnsafeMutablePointer<UInt8>
) {
    let key = Unmanaged<SigningContext>.fromOpaque(context).takeUnretainedValue().key
    let privateBytes = key.scalar
    let publicBytes = key.publicKey
    privateBytes.copyBytes(to: scalar, count: privateBytes.count)
    publicBytes.copyBytes(to: publicKey, count: publicBytes.count)
}

@_cdecl("str0m_cryptokit_sign")
public func sign(
    _ context: UnsafeMutableRawPointer, _ input: UnsafeRawPointer, _ count: Int,
    _ output: UnsafeMutablePointer<UInt8>
) -> Int {
    do {
        let key = Unmanaged<SigningContext>.fromOpaque(context).takeUnretainedValue().key
        let signature = try key.signature(UnsafeRawBufferPointer(start: input, count: count))
        signature.copyBytes(to: output, count: signature.count)
        return signature.count
    } catch {
        return 0
    }
}

@_cdecl("str0m_cryptokit_verify")
public func verify(
    _ group: Int32, _ hashSize: Int, _ publicKey: UnsafeRawPointer, _ publicCount: Int,
    _ input: UnsafeRawPointer, _ count: Int, _ signature: UnsafeRawPointer, _ signatureCount: Int
) -> Int32 {
    do {
        let publicBytes = UnsafeRawBufferPointer(start: publicKey, count: publicCount)
        let data = UnsafeRawBufferPointer(start: input, count: count)
        let der = UnsafeRawBufferPointer(start: signature, count: signatureCount)
        let valid: Bool
        switch group {
        case 23:
            let key = try P256.Signing.PublicKey(x963Representation: publicBytes)
            let sig = try P256.Signing.ECDSASignature(derRepresentation: der)
            switch hashSize {
            case 32: valid = key.isValidSignature(sig, for: SHA256.hash(data: data))
            case 48: valid = key.isValidSignature(sig, for: SHA384.hash(data: data))
            default: return 1
            }
        case 24:
            let key = try P384.Signing.PublicKey(x963Representation: publicBytes)
            let sig = try P384.Signing.ECDSASignature(derRepresentation: der)
            switch hashSize {
            case 32: valid = key.isValidSignature(sig, for: SHA256.hash(data: data))
            case 48: valid = key.isValidSignature(sig, for: SHA384.hash(data: data))
            default: return 1
            }
        default: return 1
        }
        return valid ? 0 : 1
    } catch {
        return 1
    }
}
