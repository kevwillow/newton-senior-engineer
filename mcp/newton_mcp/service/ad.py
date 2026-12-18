"""NewtonService's Active Directory tools: audit, changes, recipes and builds.

Moved from server.py unchanged; NewtonService inherits these methods. They use
self.device_for and self.devices, which NewtonService provides.
"""

from __future__ import annotations

from typing import Any

from ..ad import fixes as _ad_fixes
from ..ad import recipes as _ad_recipes
from ..ad import tools as _ad_tools
from ..ad.fixes import FixesError as _AdFixError
from ..ad.write import apply as _ad_apply
from ..ad.write import plan as _ad_write
from ..ad.write import recipe as _ad_recipe
from ..ad.write import recipe_apply as _ad_recipe_apply
from ..ad.write import render as _ad_render
from ..ad.write.errors import WriteError as _AdWriteError
from ..inventory import NewtonError


class AdMixin:
    def ad_audit(
        self,
        device_name: str,
        checks: list[str] | None = None,
    ) -> dict[str, Any]:
        device = self.device_for("newton_ad_audit", device_name)
        return _ad_tools.audit(device, checks)

    def ad_list_checks(self) -> dict[str, Any]:
        return _ad_tools.list_checks()

    def ad_plan_change(
        self,
        device: str,
        verb: str,
        sam_names: list[str] | None = None,
        value: int | str | None = None,
    ) -> dict[str, Any]:
        """Plan one change in one domain (SPEC-1.4)."""
        self.device_for("newton_ad_plan_change", device)
        try:
            planned = _ad_write.plan_change(
                device,
                verb,
                sam_names,
                value,
                devices=self.devices,
            )
        except _AdWriteError as exc:
            raise NewtonError(str(exc)) from None
        return _ad_render.plan(planned)

    def ad_plan_fix(
        self,
        device: str,
        audit_device: str,
        check_id: str,
        object_sid: str,
    ) -> dict[str, Any]:
        """Plan the fix of one finding of the AD audit (1.6.2)."""
        write_device = self.device_for("newton_ad_plan_fix", device)
        audit = self.device_for("newton_ad_audit", audit_device)
        try:
            return _ad_fixes.plan_fix(
                write_device,
                audit,
                check_id,
                object_sid,
                devices=self.devices,
            )
        except _AdFixError as exc:
            raise NewtonError(str(exc)) from None

    def ad_plan_recipe(
        self,
        device: str,
        recipe: str,
        values: dict[str, str] | None = None,
        after: str | None = None,
    ) -> dict[str, Any]:
        """Plan every step of one AD recipe and write one record (1.6.2).

        The ``after`` names the stage-1 record whose stage 2 is planned
        (1.6.3): the recipe and the values are then read from that
        record, and the device must be the device of that stage 1.
        """
        self.device_for("newton_ad_plan_recipe", device)
        try:
            if after is not None:
                return _ad_recipe.plan_stage_two(
                    after,
                    device=device,
                    recipe=recipe,
                    devices=self.devices,
                )
            return _ad_recipe.plan_recipe(
                device,
                recipe,
                values,
                devices=self.devices,
            )
        except _AdWriteError as exc:
            raise NewtonError(str(exc)) from None

    def ad_list_recipes(self, device: str) -> dict[str, Any]:
        """The AD recipes that ship with Newton (1.6.2)."""
        self.device_for("newton_ad_list_recipes", device)
        return {"result": "ok", "recipes": _ad_recipes.listing()}

    def ad_apply_recipe(self, device: str, recipe_id: str) -> dict[str, Any]:
        """Apply every step of one approved AD recipe, in order (1.6.2)."""
        self.device_for("newton_ad_apply_recipe", device)
        try:
            return _ad_recipe_apply.apply_recipe(
                device,
                recipe_id,
                devices=self.devices,
            )
        except _AdWriteError as exc:
            raise NewtonError(str(exc)) from None

    def ad_recipe_status(self, device: str, recipe_id: str) -> dict[str, Any]:
        """Read where one AD recipe stands and what its steps read (1.6.2)."""
        self.device_for("newton_ad_recipe_status", device)
        try:
            return _ad_recipe_apply.recipe_status(
                device,
                recipe_id,
                devices=self.devices,
            )
        except _AdWriteError as exc:
            raise NewtonError(str(exc)) from None

    def ad_abort_recipe(self, device: str, recipe_id: str) -> dict[str, Any]:
        """Put the armed steps of one AD recipe back, in reverse (1.6.2)."""
        self.device_for("newton_ad_abort_recipe", device)
        try:
            return _ad_recipe_apply.abort_recipe(
                device,
                recipe_id,
                devices=self.devices,
            )
        except _AdWriteError as exc:
            raise NewtonError(str(exc)) from None

    def ad_apply_change(self, device: str, plan_id: str) -> dict[str, Any]:
        """Apply one approved change and verify it on every DC with a write entry."""
        self.device_for("newton_ad_apply_change", device)
        try:
            result = _ad_apply.apply_change(
                plan_id, domain=device, devices=self.devices
            )
        except _AdWriteError as exc:
            raise NewtonError(str(exc)) from None
        return _ad_render.applied(result)

    def ad_change_status(self, device: str, plan_id: str) -> dict[str, Any]:
        """The state of one change, as the domain controller holds it."""
        self.device_for("newton_ad_change_status", device)
        try:
            result = _ad_apply.change_status(
                plan_id, domain=device, devices=self.devices
            )
        except _AdWriteError as exc:
            raise NewtonError(str(exc)) from None
        return _ad_render.applied(result)

    def ad_build_plan(self, inputs: Any, mode: str = "scripts") -> dict[str, Any]:
        """Plan one AD build (PLAN-1.5 task 8)."""
        from ..ad.build import tools as _build_tools

        try:
            return _build_tools.plan_build(inputs, mode)
        except _build_tools.BuildToolError as exc:
            raise NewtonError(str(exc)) from None

    def ad_build_run(self, plan_id: str) -> dict[str, Any]:
        """Drive one approved AD build until it stops."""
        from ..ad.build import tools as _build_tools

        try:
            return _build_tools.run(plan_id)
        except _build_tools.BuildToolError as exc:
            raise NewtonError(str(exc)) from None

    def ad_build_status(self, plan_id: str) -> dict[str, Any]:
        """The run state of one AD build, as the runner last wrote it."""
        from ..ad.build import tools as _build_tools

        try:
            return _build_tools.status(plan_id)
        except _build_tools.BuildToolError as exc:
            raise NewtonError(str(exc)) from None

    def ad_abort_change(self, device: str, plan_id: str) -> dict[str, Any]:
        """Abort one change: the domain controller puts the before-image back."""
        self.device_for("newton_ad_abort_change", device)
        try:
            result = _ad_apply.abort_change(
                plan_id, domain=device, devices=self.devices
            )
        except _AdWriteError as exc:
            raise NewtonError(str(exc)) from None
        return _ad_render.applied(result)
