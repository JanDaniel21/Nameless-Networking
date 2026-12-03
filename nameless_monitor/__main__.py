"""Allow the app to start with `python -m nameless_monitor`."""

from .main import NamelessMonitor


# This module is the small launch point; the actual window lives in main.py.
app = NamelessMonitor()
app.mainloop()
