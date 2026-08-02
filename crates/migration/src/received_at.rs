/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::abort;
use common::Server;
use email::{
    mailbox::UidMailbox,
    message::metadata::{MESSAGE_RECEIVED_MASK, MessageData, MessageMetadata},
};
use registry::schema::prelude::ObjectType;
use store::{
    Deserialize, IterateParams, SUBSPACE_PROPERTY, Serialize, SerializeInfallible, U32_LEN,
    ValueKey,
    ahash::AHashMap,
    registry::RegistryQuery,
    roaring::RoaringBitmap,
    write::{
        AlignedBytes, AnyClass, AnyKey, Archive, ArchiveVersion, Archiver, BatchBuilder,
        ValueClass, key::DeserializeBigEndian,
    },
};
use trc::AddContext;
use types::{collection::Collection, field::EmailField, keyword::Keyword};

/// Progress marker for the `received_at` backfill.
///
/// Deliberately *not* `DATABASE_SCHEMA_VERSION`: bumping that would make a
/// database carrying this fork's layout indistinguishable from a future
/// upstream v7, and upstream's own migration would then misfire on it. The key
/// is 28 bytes so it cannot collide with a real property key (always 10).
const MARKER_KEY: &[u8] = b"\x00fc:message-data-received-at";
const MARKER_STARTED: u32 = 1;
const MARKER_DONE: u32 = 2;

/// `MessageData` as archived before `received_at` was appended.
///
/// Old records can only be read through this. rkyv archives carry no schema
/// tag and `Archive::unarchive` hands out `access_unchecked` for versioned
/// archives, so reading one layout as the other yields silent garbage rather
/// than an error — which is why an interrupted run refuses to resume.
#[derive(rkyv::Serialize, rkyv::Deserialize, rkyv::Archive)]
struct LegacyMessageData {
    mailboxes: Box<[UidMailbox]>,
    keywords: Box<[Keyword]>,
    thread_id: u32,
    size: u32,
}

/// Folds each message's received date into its `MessageData` archive, so that
/// the message cache can sort by date without involving the search backend.
pub async fn backfill_received_at(server: &Server) -> trc::Result<()> {
    match read_marker(server).await? {
        Some(MARKER_DONE) => return Ok(()),
        Some(MARKER_STARTED) => abort(concat!(
            "A previous received_at backfill did not finish, leaving the message archives ",
            "in a mix of layouts that cannot be told apart. Restore the pre-migration backup ",
            "of the property table before starting again."
        )),
        _ => (),
    }
    write_marker(server, MARKER_STARTED).await?;

    for account_id in server
        .registry()
        .query::<RoaringBitmap>(RegistryQuery::new(ObjectType::Account))
        .await
        .caused_by(trc::location!())?
    {
        migrate_account(server, account_id)
            .await
            .add_context(|err| err.account_id(account_id).caused_by(trc::location!()))?;
    }

    write_marker(server, MARKER_DONE).await
}

async fn migrate_account(server: &Server, account_id: u32) -> trc::Result<()> {
    // The date lives in the metadata archive, which is far larger than the data
    // archive; collect it up front (one range scan, ~12 bytes per message held)
    // rather than point-reading it per message in the rewrite pass.
    let mut received_at: AHashMap<u32, u64> = AHashMap::new();
    iterate_property(server, account_id, EmailField::Metadata, |document_id, value| {
        let archive = <Archive<AlignedBytes> as Deserialize>::deserialize(value)?;
        received_at.insert(
            document_id,
            archive.unarchive::<MessageMetadata>()?.rcvd_attach.to_native() & MESSAGE_RECEIVED_MASK,
        );
        Ok(true)
    })
    .await?;

    let mut rewritten = Vec::new();
    iterate_property(server, account_id, EmailField::Archive, |document_id, value| {
        let archive = <Archive<AlignedBytes> as Deserialize>::deserialize(value)?;
        let version = archive.version;
        let legacy = archive.unarchive::<LegacyMessageData>()?;
        let data = MessageData {
            mailboxes: legacy.mailboxes.iter().map(|m| m.to_native()).collect(),
            keywords: legacy.keywords.iter().map(|k| k.to_native()).collect(),
            thread_id: legacy.thread_id.to_native(),
            size: legacy.size.to_native(),
            received_at: received_at.get(&document_id).copied().unwrap_or_default(),
        };
        rewritten.push((document_id, reserialize(data, version)?));
        Ok(true)
    })
    .await?;

    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Email);

    for (document_id, bytes) in rewritten {
        batch
            .with_document(document_id)
            .set(ValueClass::Property(EmailField::Archive.into()), bytes);

        if batch.is_large_batch() {
            server
                .store()
                .write(batch.build_all())
                .await
                .caused_by(trc::location!())?;
            batch = BatchBuilder::new();
            batch
                .with_account_id(account_id)
                .with_collection(Collection::Email);
        }
    }

    if !batch.is_empty() {
        server
            .store()
            .write(batch.build_all())
            .await
            .caused_by(trc::location!())?;
    }

    Ok(())
}

/// Re-archives `data` keeping the record's original change id: the message
/// cache keys off it, so minting a new one would read as "every message
/// changed" to every connected client.
fn reserialize(data: MessageData, version: ArchiveVersion) -> trc::Result<Vec<u8>> {
    match version {
        ArchiveVersion::Versioned { change_id, .. } => {
            let (offset, bytes) = Archiver::new(data).serialize_versioned()?;
            let offset = offset as usize;
            let mut out = Vec::with_capacity(bytes.len());
            out.extend_from_slice(&bytes[..offset]);
            out.extend_from_slice(&change_id.to_be_bytes());
            out.push(*bytes.last().unwrap());
            Ok(out)
        }
        _ => Archiver::new(data).serialize(),
    }
}

async fn iterate_property(
    server: &Server,
    account_id: u32,
    field: EmailField,
    mut cb: impl FnMut(u32, &[u8]) -> trc::Result<bool> + Send + Sync,
) -> trc::Result<()> {
    let key = |document_id| ValueKey {
        account_id,
        collection: Collection::Email.into(),
        document_id,
        class: ValueClass::Property(field.into()),
    };

    server
        .store()
        .iterate(IterateParams::new(key(0), key(u32::MAX)), |key, value| {
            cb(key.deserialize_be_u32(key.len() - U32_LEN)?, value)
        })
        .await
        .caused_by(trc::location!())
}

async fn read_marker(server: &Server) -> trc::Result<Option<u32>> {
    server
        .store()
        .get_value::<u32>(AnyKey {
            subspace: SUBSPACE_PROPERTY,
            key: MARKER_KEY.to_vec(),
        })
        .await
        .caused_by(trc::location!())
}

async fn write_marker(server: &Server, value: u32) -> trc::Result<()> {
    let mut batch = BatchBuilder::new();
    batch.set(
        ValueClass::Any(AnyClass {
            subspace: SUBSPACE_PROPERTY,
            key: MARKER_KEY.to_vec(),
        }),
        value.serialize(),
    );

    server
        .store()
        .write(batch.build_all())
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}
