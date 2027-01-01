class ThemeManager:
    """Manages light and dark theme colors for the ForensicPack application."""
    
    _themes = {
        "dark": {
            "BG": "#101318",
            "BG2": "#191d24",
            "BG3": "#252b35",
            "BORDER": "#343d4a",
            "FG": "#dce1e9",
            "FG2": "#a2adbd",
            "ACCENT": "#8bbaff",
            "TINT": "#203956",
            "RAIL": "#14181f",
            "RULE": "#292f39",
            "PRIMARY": "#155ecc",
            "HOVER": "#104daa",
            "GREEN": "#50d1ac",
            "YELLOW": "#f3bd69",
            "RED": "#ff9090",
            "WHITE": "#f6f8fb",
            "PURPLE": "#bbadf6",
        },
        "light": {
            "BG": "#f4f6f9",
            "BG2": "#ffffff",
            "BG3": "#e8edf4",
            "BORDER": "#ccd4e0",
            "FG": "#273449",
            "FG2": "#50617a",
            "ACCENT": "#1359b7",
            "TINT": "#dfecff",
            "RAIL": "#fcfdff",
            "RULE": "#dfe5ed",
            "PRIMARY": "#1e61d3",
            "HOVER": "#164ead",
            "GREEN": "#046751",
            "YELLOW": "#865400",
            "RED": "#b51e36",
            "WHITE": "#142033",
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
