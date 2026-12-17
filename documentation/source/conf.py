"""Sphinx configuration for FlashLock API documentation."""

import os
import sys

sys.path.insert(0, os.path.abspath("../.."))

project = "FlashLock"
copyright = "2026, FlashLock contributors"
author = "FlashLock contributors"
extensions = ["sphinx.ext.autodoc", "sphinx.ext.napoleon"]
templates_path = ["_templates"]
exclude_patterns = ["_build"]
html_theme = "alabaster"
autodoc_typehints = "description"
napoleon_google_docstring = True
napoleon_numpy_docstring = False
