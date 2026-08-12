/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::propfind::PrincipalPropFind;
use common::{Server, auth::AccessToken};
use dav_proto::schema::{
    property::{DavProperty, PrincipalProperty, WebDavProperty},
    request::{PrincipalPropertySearch, PropFind},
    response::MultiStatus,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::prelude::{ObjectType, Property};
use store::{registry::RegistryQuery, roaring::RoaringBitmap};
use trc::AddContext;
use types::collection::Collection;
use types::dead_property::DeadElementTag;

fn is_calendarserver_email_address_set(tag: &DeadElementTag) -> bool {
    tag.name == "email-address-set"
        && tag
            .attrs
            .as_deref()
            .is_some_and(|a| a.contains("http://calendarserver.org/ns/"))
}

pub(crate) trait PrincipalPropSearch: Sync + Send {
    fn handle_principal_property_search(
        &self,
        access_token: &AccessToken,
        request: PrincipalPropertySearch,
    ) -> impl Future<Output = crate::Result<HttpResponse>> + Send;
}

impl PrincipalPropSearch for Server {
    async fn handle_principal_property_search(
        &self,
        access_token: &AccessToken,
        mut request: PrincipalPropertySearch,
    ) -> crate::Result<HttpResponse> {
        let mut search_text = None;
        let mut search_address = None;
        // Apple's Location-field room search sends this as a `type="ROOM"` attribute on the
        // root <principal-property-search> element rather than as a regular property-search
        // criterion -- see PrincipalPropertySearch::parse in dav-proto's acl.rs.
        let mut search_user_type = request.principal_type.take();

        for prop_search in request.property_search {
            if prop_search.match_.is_empty() {
                continue;
            }
            match prop_search.property {
                DavProperty::WebDav(WebDavProperty::DisplayName) => {
                    search_text = Some(prop_search.match_);
                }
                DavProperty::Principal(PrincipalProperty::CalendarUserAddressSet) => {
                    search_address = Some(prop_search.match_);
                }
                DavProperty::DeadProperty(ref tag) if is_calendarserver_email_address_set(tag) => {
                    search_address = Some(prop_search.match_);
                }
                DavProperty::Principal(PrincipalProperty::CalendarUserType) => {
                    search_user_type = Some(prop_search.match_);
                }
                _ => {}
            }
        }

        let mut ids = RoaringBitmap::new();
        if let Some(search_for) = search_text {
            let text_ids = self
                .registry()
                .query::<RoaringBitmap>(
                    RegistryQuery::new(ObjectType::Account)
                        .with_tenant(access_token.tenant_id())
                        .text(Property::Text, search_for),
                )
                .await
                .caused_by(trc::location!())?;
            ids.extend(text_ids);
        }
        if let Some(search_for) = search_address {
            // Clients (e.g. Apple's CalendarServer-derived directory search) send the
            // calendar user address including the "mailto:" scheme -- strip it before
            // resolving, since account lookups match on bare local@domain.
            let address = search_for
                .strip_prefix("mailto:")
                .or_else(|| search_for.strip_prefix("MAILTO:"))
                .unwrap_or(&search_for);

            if address.contains('@') {
                // A complete address -- try an exact lookup first.
                if let Some(account_id) = self
                    .account_id_from_email(address, false)
                    .await
                    .caused_by(trc::location!())?
                {
                    ids.insert(account_id);
                }
            }

            // Directory search typically matches on a partial string (e.g.
            // match-type="starts-with") against just the local part, before there's a
            // complete address to look up exactly -- fall back to the same free-text
            // search used for displayname.
            let local_part = address.split('@').next().unwrap_or(address);
            if !local_part.is_empty() {
                let text_ids = self
                    .registry()
                    .query::<RoaringBitmap>(
                        RegistryQuery::new(ObjectType::Account)
                            .with_tenant(access_token.tenant_id())
                            .text(Property::Text, local_part.to_string()),
                    )
                    .await
                    .caused_by(trc::location!())?;
                ids.extend(text_ids);
            }
        }

        if let Some(user_type) = search_user_type {
            // Apple's Location-field autocomplete sends this alongside the text/address
            // search to restrict hits to bookable rooms/resources -- without this filter,
            // any regular user whose name/email happens to match the typed text would also
            // show up as a location suggestion.
            let user_type = user_type.to_ascii_uppercase();
            let mut filtered_ids = RoaringBitmap::new();
            for account_id in ids.into_iter() {
                let account = self.account(account_id).await.caused_by(trc::location!())?;
                let matches = match user_type.as_str() {
                    "ROOM" => account.is_room(),
                    "RESOURCE" => account.is_resource(),
                    "INDIVIDUAL" => account.is_user_account(),
                    "GROUP" => !account.is_user_account() && !account.is_room() && !account.is_resource(),
                    _ => true,
                };
                if matches {
                    filtered_ids.insert(account_id);
                }
            }
            ids = filtered_ids;
        }

        let mut response = MultiStatus::new(Vec::with_capacity(16));
        if !ids.is_empty() {
            if request.properties.is_empty() {
                request
                    .properties
                    .push(DavProperty::WebDav(WebDavProperty::DisplayName));
            }
            let request = PropFind::Prop(request.properties);
            self.prepare_principal_propfind_response(
                access_token,
                Collection::Principal,
                ids.into_iter(),
                &request,
                &mut response,
            )
            .await?;
        }

        Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.to_string()))
    }
}
