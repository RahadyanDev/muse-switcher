package org.museswitcher.android.data

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Per-account VPN is Windows-only: Android must preserve the versioned
 * `network` field verbatim through store/backup/sync round-trips and
 * fail closed (never open direct) for VPN, unknown-mode, malformed, or
 * newer-version selections.
 */
class AccountNetworkTest {

    private fun account(networkJson: String?) = AccountRecord(
        id = "acc-1",
        alias = "Fixture",
        network = networkJson?.let { Json.parseToJsonElement(it) },
    )

    @Test
    fun legacyAndSupportedSelectionsMayOpen() {
        assertFalse(account(null).networkBlocksDirectOpen())
        assertFalse(
            account("""{"version":1,"mode":"system","vpn":null}""")
                .networkBlocksDirectOpen()
        )
        assertFalse(
            account("""{"version":1,"mode":"custom_proxy","vpn":null}""")
                .networkBlocksDirectOpen()
        )
        assertFalse(AccountRecord(id = "a", alias = "b", network = JsonNull)
            .networkBlocksDirectOpen())
    }

    @Test
    fun vpnUnknownAndFutureSelectionsFailClosed() {
        val blocked = listOf(
            """{"version":1,"mode":"vpn","vpn":{"provider":"vpngate","country":"jp","lastGoodServer":"203.0.113.7"}}""",
            """{"version":1,"mode":"wireguard","vpn":{"country":"jp"}}""",
            """{"version":99,"mode":"system"}""",
            """{"version":99,"mode":"custom_proxy"}""",
            """{"version":99,"mode":"vpn","vpn":{"provider":"vpngate","country":"jp"}}""",
            """{"mode":"system"}""",
            """{"version":"1","mode":"system"}""",
            """{"version":1}""",
            """{"version":1,"mode":""}""",
            """"vpn"""",
            """42""",
            """["vpn"]""",
        )
        for (raw in blocked) {
            assertTrue(raw, account(raw).networkBlocksDirectOpen())
        }
    }

    @Test
    fun networkSurvivesStoreAndBackupRoundTripsVerbatim() {
        // Unknown version/mode plus unknown extra fields: Android is a
        // verbatim carrier, so nothing may be reinterpreted or dropped.
        val network = buildJsonObject {
            put("version", 99)
            put("mode", "wireguard")
            putJsonObject("vpn") {
                put("provider", "wireguard")
                put("country", "jp")
                put("futureField", true)
            }
            putJsonObject("futureTopLevel") { put("x", 1) }
        }
        val original = AccountRecord(id = "acc-1", alias = "Fixture", network = network)

        val storedJson = MuseJson.encodeToString(AccountRecord.serializer(), original)
        val restored = MuseJson.decodeFromString(AccountRecord.serializer(), storedJson)
        assertEquals(network, restored.network)
        assertTrue(restored.networkBlocksDirectOpen())

        val dto = original.toBackupAccountDto()
        assertEquals(network, dto.network)
        val payloadJson = MuseJson.encodeToString(
            BackupPayload.serializer(),
            BackupPayload(accounts = listOf(dto)),
        )
        val payload = MuseJson.decodeFromString(BackupPayload.serializer(), payloadJson)
        assertEquals(network, payload.accounts.single().network)

        val imported = payload.accounts.single().toAccountRecord("#0064E0")
        assertEquals(network, imported.network)
        assertTrue(imported.networkBlocksDirectOpen())
    }

    @Test
    fun mergePreservesNetworkAndOldBackupDoesNotEraseIt() {
        val vpnNetwork = Json.parseToJsonElement(
            """{"version":1,"mode":"vpn","vpn":{"provider":"vpngate","country":"kr"}}"""
        )
        val existing = AccountRecord(id = "acc-1", alias = "Old", network = vpnNetwork)

        // Older backup without the field: stored VPN selection survives.
        val oldDto = BackupAccountDto(id = "acc-1", alias = "New", network = null)
        val mergedOld = existing.mergedWithBackup(oldDto)
        assertEquals("New", mergedOld.alias)
        assertEquals(vpnNetwork, mergedOld.network)
        assertTrue(mergedOld.networkBlocksDirectOpen())

        // Backup carrying a selection wins verbatim, including a
        // deliberate change back to system made on Windows.
        val systemNetwork = Json.parseToJsonElement(
            """{"version":1,"mode":"system","vpn":null}"""
        )
        val mergedSystem = existing.mergedWithBackup(
            BackupAccountDto(id = "acc-1", alias = "New", network = systemNetwork)
        )
        assertEquals(systemNetwork, mergedSystem.network)
        assertFalse(mergedSystem.networkBlocksDirectOpen())

        // New account from a DTO without the field stays legacy/null.
        val fresh = BackupAccountDto(id = "acc-2", alias = "Fresh")
            .toAccountRecord("#0064E0")
        assertNull(fresh.network)
        assertFalse(fresh.networkBlocksDirectOpen())
    }
}
