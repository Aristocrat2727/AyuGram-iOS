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

    // SHA1(key) last 8 bytes read big-endian — MTProto auth_key_id derivation.
    public static func authKeyId(for key: Data) -> Int64 {
        let digest = Insecure.SHA1.hash(data: key)
        let bytes = Array(digest)
        var value: Int64 = 0
        for b in bytes[(bytes.count - 8)...] {
            value = (value << 8) | Int64(b)
        }
        return value
    }

    // Installs the imported session as the current account. After the app
    // reloads its account contexts, SharedAccountContext opens the record,
    // accountWithId restores the key from backupData, and the session comes
    // up authorized — no SMS/QR involved.
    //
    // v5: after the account record is installed we must fetch the real
    // TelegramUser from the server (users.getUsers with .inputUserSelf over
    // the imported key), write it into the fresh postbox and rewrite the
    // account state with the true peerId. Without this the account starts up
    // with a bare "RESTORED <id>" name, dead Settings tab and chats stuck at
    // "Updating...", because nothing in the local database knows who "me" is.
    public static func installSession(
        _ imported: SGImportedSession,
        accountManager: AccountManager<TelegramAccountManagerTypes>,
        network: Network,
        userIdOverride: Int64?
    ) -> Signal<Never, NoError> {
        let provisionalUserId = userIdOverride ?? imported.userId ?? 0
        let keyId = authKeyId(for: imported.authKey)
        let backup = AccountBackupData(
            masterDatacenterId: imported.dcId,
            peerId: provisionalUserId,
            masterDatacenterKey: imported.authKey,
            masterDatacenterKeyId: keyId,
            notificationEncryptionKeyId: nil,
            notificationEncryptionKey: nil,
            additionalDatacenterKeys: [:]
        )
        let accountId = generateAccountRecordId()
        return accountManager.transaction { transaction -> Bool in
            transaction.setCurrentId(accountId)
            transaction.updateRecord(accountId, { _ in
                return AccountRecord(
                    id: accountId,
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
            // Once the account spins up from backupData, fetch "me" from the
            // server and persist it. Retry a few times: the network needs a
            // moment to bring the imported key up (authExport/authorize flow
            // on first connect can briefly report the key as unknown).
            return fetchAndPersistSelf(network: network, accountId: accountId, accountManager: accountManager, backup: backup, attempt: 0)
        }
    }

    private static func fetchAndPersistSelf(
        network: Network,
        accountId: AccountRecordId,
        accountManager: AccountManager<TelegramAccountManagerTypes>,
        backup: AccountBackupData,
        attempt: Int
    ) -> Signal<Never, NoError> {
        let request: Signal<[Api.User], MTRpcError> = network.request(Api.functions.users.getUsers(id: [.inputUserSelf]))
        let fetchUser: Signal<TelegramUser?, NoError> = request
        |> map { users -> TelegramUser? in
            for user in users {
                if case let .user(data) = user {
                    return TelegramUser(user: .user(data))
                }
            }
            return nil
        }
        |> `catch` { _ -> Signal<TelegramUser?, NoError> in
            return .single(nil)
        }
        return fetchUser
        |> mapToSignal { user -> Signal<Never, NoError> in
            guard let user = user else {
                if attempt < 4 {
                    return .complete()
                        |> delay(2.0 + Double(attempt) * 2.0, queue: Queue.concurrentDefaultQueue())
                        |> then(fetchAndPersistSelf(network: network, accountId: accountId, accountManager: accountManager, backup: backup, attempt: attempt + 1))
                }
                return .complete()
            }
            let realPeerId = user.id
            let realUserId = realPeerId.toInt64()
            // Fix the account state with the true peerId (the provisional one
            // from the prompt or the Pyrogram row may be wrong/stale).
            return accountManager.transaction { transaction -> Bool in
                transaction.updateRecord(accountId, { record in
                    var attributes = record.attributes
                    attributes.removeAll { attribute in
                        if case .backupData = attribute { return true }
                        return false
                    }
                    let fixedBackup = AccountBackupData(
                        masterDatacenterId: backup.masterDatacenterId,
                        peerId: realUserId,
                        masterDatacenterKey: backup.masterDatacenterKey,
                        masterDatacenterKeyId: backup.masterDatacenterKeyId,
                        notificationEncryptionKeyId: nil,
                        notificationEncryptionKey: nil,
                        additionalDatacenterKeys: [:]
                    )
                    attributes.append(.backupData(AccountBackupDataAttribute(data: fixedBackup)))
                    return AccountRecord(id: accountId, attributes: attributes, temporarySessionId: nil)
                })
                return true
            }
            |> mapToSignal { _ -> Signal<Never, NoError> in
                return .complete()
            }
        }
    }
}
