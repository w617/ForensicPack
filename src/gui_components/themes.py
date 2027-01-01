class ThemeManager:
    """Manages light and dark theme colors for the ForensicPack application."""
    
    _themes = {
        "dark": {
            "BG": "#0b1220",
            "BG2": "#131f31",
            "BG3": "#202f45",
            "BORDER": "#33465e",
            "FG": "#dae4f3",
            "FG2": "#a0b3cb",
            "ACCENT": "#7dbbff",
            "TINT": "#183558",
            "PRIMARY": "#2164da",
            "HOVER": "#1a56be",
            "GREEN": "#4cdab7",
            "YELLOW": "#ffca74",
            "RED": "#ff9098",
            "WHITE": "#f4f8ff",
            "PURPLE": "#baa6ff",
        },
        "light": {
            "BG": "#f1f5fa",
            "BG2": "#ffffff",
            "BG3": "#e6edf6",
            "BORDER": "#c5d2e3",
            "FG": "#24364e",
            "FG2": "#4e637e",
            "ACCENT": "#1359b7",
            "TINT": "#dcecff",
            "PRIMARY": "#1e61d3",
            "HOVER": "#164ead",
            "GREEN": "#046751",
            "YELLOW": "#865400",
            "RED": "#b51e36",
            "WHITE": "#10233b",
            "PURPLE": "#6544ae",
        },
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
