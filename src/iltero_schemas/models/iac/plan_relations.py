"""Gives ``plan_configures``: which resources of a Terraform plan configure which others."""

from __future__ import annotations

from iltero_schemas.models.iac.tools.terraform_plan import plan_configures

__all__ = ["plan_configures"]
