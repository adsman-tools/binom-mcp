"""Prepare verifiable changes using the same readbacks as the SDK executors."""

from functools import partial
from inspect import signature

from . import campaign_groups, configuration_batch, rotation_binding
from .api import ApiService
from .domains import DomainService, require
from .errors import ConnectorError
from .mark_batch import MarkBatch
from .mark_clear import MarkClear
from .marks import scope as mark_scope
from .portable_scope import campaign_ids
from .security import operation_id
from .split_model import numeric_id


class ConfigurationService:
    OPERATIONS = frozenset({
        "campaign-group", "domain-create", "domain-group", "rotation-edit", "rotation-bind", "protect", "mark-clear",
    })

    def __init__(self, client):
        self.client = client
        self.api = ApiService(client)

    def prepare(self, grant_id, command_id, kind, spec):
        require(kind in self.OPERATIONS and isinstance(spec, dict), "configuration_plan_invalid")
        handler = getattr(self, "_" + kind.replace("-", "_"))
        try:
            args = signature(handler).bind(grant_id, operation_id(command_id), **spec)
        except TypeError:
            raise ConnectorError("configuration_plan_fields_invalid") from None
        return handler(*args.args, **args.kwargs)

    def _allowed_campaigns(self, session, grant_id, ids):
        selected = campaign_ids(ids)
        if self.client.profile.portable:
            grant = session.grant(grant_id, "api_read")
            require(selected <= set(grant["campaign_ids"]), "grant_target_denied")

    def _domain_create(self, grant, cid, domain_id, host):
        domains = DomainService(self.client)
        before = domains.snapshot(grant, identity=False)
        return domains.prepare_create(cid, before["index"], domain_id, host)[0]

    def _domain_group(self, grant, cid, domain_ids, group_id):
        domains = DomainService(self.client)
        before = domains.snapshot(grant, identity=False, groups=True)
        require(operation_id(group_id) in before["groups"], "domain_group_missing")
        return domains.prepare_group(cid, before["index"], domain_ids, group_id)[0]

    def _campaign_group(self, grant, cid, campaign_ids, group, max_pages=5):
        require(type(max_pages) is int and 1 <= max_pages <= 100 and isinstance(group, str) and group,
                "campaign_group_move_scope_invalid")
        ids = [numeric_id(value) for value in campaign_ids]
        with self.client.state.session() as session:
            self._allowed_campaigns(session, grant, ids)

            def read(operation, **arguments):
                return configuration_batch.observed_read(self.api, session, grant, operation, **arguments)[0]

            groups = campaign_groups.group_catalogue(read)
            require(group in groups, "campaign_group_missing")
            before = campaign_groups.group_membership(campaign_groups.campaign_info(read, max_pages), ids)
        return campaign_groups.prepare(self.api, cid, ids, before, group, groups[group], max_pages)

    def _protect(self, grant, cid, campaign_ids, settings):
        require(isinstance(settings, dict) and settings.keys() == configuration_batch.PROTECT_FIELDS
                and all(type(value) is bool for value in settings.values()), "binom_protect_settings_invalid")
        ids = [numeric_id(value) for value in campaign_ids]
        with self.client.state.session() as session:
            self._allowed_campaigns(session, grant, ids)
            before = {key: configuration_batch.observe_protect(self.api, session, grant, key)[0] for key in ids}
        expected = {key: value | settings for key, value in before.items()}
        return self.api.prepare(cid, configuration_batch.PROTECT_MASS, body={"campaignIds": list(map(int, ids)), **settings},
                                _verification={"kind": "protect_change", "before": before, "expected": expected})

    def _rotation_edit(self, grant, cid, rotation_id, changes, generated_route_ids=False, traffic_source_names=None):
        rid = numeric_id(rotation_id)
        require(isinstance(changes, dict) and changes and changes.keys() <= {"name", "groupUuid", "defaultPaths", "rules"}
                and type(generated_route_ids) is bool, "rotation_edit_scope_invalid")
        path = {"id": rid}
        with self.client.state.session() as session:
            read = partial(configuration_batch.observed_read, self.api, session, grant)
            current, _ = read(configuration_batch.DETAIL, path_parameters=path)
            before = configuration_batch.rotation_snapshot(self.api.catalog, current, rid)
            attachments = before["campaign_ids"]
            if attachments:
                self._allowed_campaigns(session, grant, [str(key) for key in attachments])
                listed, _ = read(configuration_batch.ATTACHED, path_parameters={"rotationId": rid})
                require(configuration_batch.row_ids(listed) == attachments, "rotation_attachments_mismatch")
        body = before["wire"] | changes
        request = self.api._request(configuration_batch.EDIT, path_parameters=path, body=body)
        expected = before | {"wire": request.body}
        if traffic_source_names is not None:
            require(isinstance(traffic_source_names, dict), "rotation_traffic_source_names_unverified")
            expected["traffic_source_names"] = traffic_source_names
        verification = {"kind": "rotation_edit", "before": {rid: before}, "expected": {rid: expected},
                        "bound": bool(attachments), "generated_route_ids": generated_route_ids,
                        "extra_reads": [configuration_batch.ATTACHED] if attachments else []}
        return self.api.prepare(cid, configuration_batch.EDIT, path_parameters=path, body=body, _verification=verification)

    def _rotation_bind(self, grant, cid, campaign_id, rotation_id):
        campaign_id, rotation_id = numeric_id(campaign_id), numeric_id(rotation_id)
        with self.client.state.session() as session:
            self._allowed_campaigns(session, grant, [campaign_id])
            read = partial(configuration_batch.observed_read, self.api, session, grant)
            campaign, tags, _ = rotation_binding.read_campaign(read, campaign_id)
            rotation, attachments, _ = rotation_binding.read_rotation(read, rotation_id)
        require(campaign["rotationId"] is None and int(campaign_id) not in attachments,
                "rotation_binding_requires_unattached_campaign")
        verification = {"kind": rotation_binding.KIND, "campaign_id": campaign_id, "rotation_id": rotation_id,
                        "campaign_before": campaign, "tag_ids": tags, "rotation_before": rotation,
                        "attachments_before": attachments, "extra_reads": list(rotation_binding.READS[1:])}
        return self.api.prepare(cid, rotation_binding.PATCH, path_parameters={"id": campaign_id},
                                body={"rotationId": int(rotation_id)}, _verification=verification)

    def _mark_clear(self, grant, cid, target):
        target = mark_scope(target)
        before = MarkBatch(self.client).read(grant, [target])[target["token_value"]]
        return MarkClear(self.client).prepare([(cid, before)])[cid]
