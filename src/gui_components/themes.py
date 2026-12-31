class ThemeManager:
    """Manages light and dark theme colors for the ForensicPack application."""
    
    _themes = {
        "dark": {
            "BG": "#10151c",
            "BG2": "#171e28",
            "BG3": "#202a37",
            "BORDER": "#344356",
            "FG": "#d7e0eb",
            "FG2": "#a5b4c6",
            "ACCENT": "#84bbff",
            "GREEN": "#64d5ac",
            "YELLOW": "#f0be6a",
            "RED": "#ff908e",
            "WHITE": "#f5f8fc",
            "PURPLE": "#b2abff",
        },
        "light": {
            "BG": "#ffffff",
            "BG2": "#f6f8fa",
            "BG3": "#eaeef2",
            "BORDER": "#d0d7de",
            "FG": "#24292f",
            "FG2": "#57606a",
            "ACCENT": "#095bbf",
            "GREEN": "#116631",
            "YELLOW": "#845500",
            "RED": "#b31d2a",
            "WHITE": "#24292f",
            "PURPLE": "#7040bd",
        }
    }

    def __init__(self, theme_name="dark"):
        self.current_theme_name = theme_name if theme_name in self._themes else "dark"

    def get_color(self, name: str) -> str:
        return self._themes[self.current_theme_name].get(name, "#000000")

    def toggle_theme(self):
        self.current_theme_name = "light" if self.current_theme_name == "dark" else "dark"

    @property
    def BG(self) -> str: return self.get_color("BG")
    @property
    def BG2(self) -> str: return self.get_color("BG2")
    @property
    def BG3(self) -> str: return self.get_color("BG3")
    @property
    def BORDER(self) -> str: return self.get_color("BORDER")
    @property
    def FG(self) -> str: return self.get_color("FG")
    @property
    def FG2(self) -> str: return self.get_color("FG2")
    @property
    def ACCENT(self) -> str: return self.get_color("ACCENT")
    @property
    def GREEN(self) -> str: return self.get_color("GREEN")
    @property
    def YELLOW(self) -> str: return self.get_color("YELLOW")
    @property
    def RED(self) -> str: return self.get_color("RED")
    @property
    def WHITE(self) -> str: return self.get_color("WHITE")
    @property
    def PURPLE(self) -> str: return self.get_color("PURPLE")

# Global theme instance
theme = ThemeManager()
