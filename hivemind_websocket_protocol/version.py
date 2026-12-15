# START_VERSION_BLOCK
VERSION_MAJOR = 1
VERSION_MINOR = 0
VERSION_BUILD = 8
VERSION_ALPHA = 1
# END_VERSION_BLOCK

# Thalovant fork build (PEP 440 local version); not in upstream releases.
VERSION_LOCAL = "thalovant.1"

__version__ = (f"{VERSION_MAJOR}.{VERSION_MINOR}.{VERSION_BUILD}"
               + (f"a{VERSION_ALPHA}" if VERSION_ALPHA else "")
               + (f"+{VERSION_LOCAL}" if VERSION_LOCAL else ""))
