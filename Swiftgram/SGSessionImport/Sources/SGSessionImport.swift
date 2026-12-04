import Foundation
import CryptoKit
import sqlcipher
import Postbox
import TelegramCore
import SwiftSignalKit

// Login via a Telethon/Pyrogram `.session` file (plain SQLite). Parses the
// auth_key + dc_id out of the file and installs it as a new account through
// the standard AccountBackupData restore path (the same one used for
// cross-device session transfer), so TelegramCore treats the imported
// account exactly like a normally logged-in one.

public enum SGSessionImportError: Error, CustomStringConvertible {
    case cannotOpen(String)
    case unrecognizedSchema
    case noUsableRow

    public var description: String {
        switch self {
        case .cannotOpen(let message): return "cannot open session file: \(message)"
        case .unrecognizedSchema: return "'sessions' table doesn't match Telethon or Pyrogram schema"
        case .noUsableRow: return "no row in 'sessions' has a non-empty auth_key"
        }
    }
}

public struct SGImportedSession {
    public let dcId: Int32
    public let authKey: Data
    public let userId: Int64?
}

public enum SGSessionImport {
    private static func columnNames(_ db: OpaquePointer, table: String) -> Set<String> {
        var names = Set<String>()
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(table))", -1, &stmt, nil) == SQLITE_OK else {
            return names
        }
        defer { sqlite3_finalize(stmt) }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let cName = sqlite3_column_text(stmt, 1) {
                names.insert(String(cString: cName))
            }
        }
        return names
    }

    public static func importSession(atPath path: String) throws -> SGImportedSession {
        var db: OpaquePointer?
        guard sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let db = db else {
            throw SGSessionImportError.cannotOpen("sqlite3_open failed")
        }
        defer { sqlite3_close(db) }

        let cols = columnNames(db, table: "sessions")
        // Telethon: dc_id, server_address, port, auth_key, takeout_id, tmp_auth_key (no user_id)
        // Pyrogram: dc_id, api_id, test_mode, auth_key, date, user_id, is_bot
        let isPyrogram = cols.contains("user_id") && cols.contains("test_mode")
        let hasAuthKey = cols.contains("auth_key") && cols.contains("dc_id")
        guard hasAuthKey, isPyrogram || cols.contains("server_address") else {
            throw SGSessionImportError.unrecognizedSchema
        }

        var stmt: OpaquePointer?
        let sql = "SELECT dc_id, auth_key\(isPyrogram ? ", user_id" : "") FROM sessions"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt = stmt else {
            throw SGSessionImportError.cannotOpen("sqlite3_prepare failed")
        }
        defer { sqlite3_finalize(stmt) }

        var best: SGImportedSession?
        while sqlite3_step(stmt) == SQLITE_ROW {
            let dcId = Int32(sqlite3_column_int(stmt, 0))
            guard let blob = sqlite3_column_blob(stmt, 1) else { continue }
            let blobSize = Int(sqlite3_column_bytes(stmt, 1))
            guard blobSize == 256 else { continue } // a real MTProto auth key
            let authKey = Data(bytes: blob, count: blobSize)
            var userId: Int64?
            if isPyrogram {
                let v = sqlite3_column_int64(stmt, 2)
                if v != 0 { userId = v }
            }
            best = SGImportedSession(dcId: dcId, authKey: authKey, userId: userId)
        }
        guard let imported = best else {
            throw SGSessionImportError.noUsableRow
        }
        return imported
    }

    // SHA1(key) last 8 bytes — MTDatacenterAuthMessage's key-id derivation.
    public static func authKeyId(for key: Data) -> Int64 {
        let digest = Insecure.SHA1.hash(data: key)
        let bytes = Array(digest)
        var value: Int64 = 0
        withUnsafeMutableBytes(of: &value) { dest in
            dest.copyBytes(from: bytes[(bytes.count - 8)...])
        }
        return value
    }

    // Installs the imported session as the current account. After the app
    // reloads its account contexts, SharedAccountContext opens the record,
    // accountWithId restores the key from backupData, and the session comes
    // up authorized — no SMS/QR involved.
    public static func installSession(
        _ imported: SGImportedSession,
        accountManager: AccountManager<TelegramAccountManagerTypes>,
        userIdOverride: Int64?
    ) -> Signal<Never, NoError> {
        let peerIdRaw = userIdOverride ?? imported.userId ?? 0
        let keyId = authKeyId(for: imported.authKey)
        let backup = AccountBackupData(
            masterDatacenterId: imported.dcId,
            peerId: peerIdRaw,
            masterDatacenterKey: imported.authKey,
            masterDatacenterKeyId: keyId,
            notificationEncryptionKeyId: nil,
            notificationEncryptionKey: nil,
            additionalDatacenterKeys: [:]
        )
        return accountManager.transaction { transaction -> Bool in
            let id = generateAccountRecordId()
            transaction.setCurrentId(id)
            transaction.updateRecord(id, { _ in
                return AccountRecord(
                    id: id,
                    attributes: [
                        .environment(AccountEnvironmentAttribute(environment: .production)),
                        .sortOrder(AccountSortOrderAttribute(order: 1)),
                        .backupData(AccountBackupDataAttribute(data: backup))
                    ],
                    temporarySessionId: nil
                )
            })
            // Drop the login-flow auth record: otherwise the unauthorized window
            // stays up (black screen) while the new account becomes the primary.
            transaction.removeAuth()
            return true
        }
        |> mapToSignal { _ -> Signal<Never, NoError> in
            return .complete()
        }
    }
}
