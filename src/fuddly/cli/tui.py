from textual import events
from textual.css.query import NoMatches
from typing import Iterable

from fuddly.framework.logger import Logger
from fuddly.framework.plumbing import FmkPlumbing
import fuddly.cli.argparse_wrapper as argparse
from fuddly.framework.global_resources import fuddly_version
from fuddly.libs.utils import RichTerm

import time
import asyncio
import select
import os
import re
from pathlib import Path

from rich.console import Console
from rich.traceback import install
install()
from textual.widgets import RichLog, TabbedContent, TabPane, DirectoryTree
from textual.app import App
from textual.containers import Horizontal, Vertical, VerticalScroll, HorizontalGroup
from textual.widgets import Input, Static, Button, Select, Label, Footer
from textual.widget import Widget
from textual.geometry import Size
from rich.text import Text

from fuddly.framework.global_resources import *
from fuddly.framework.data import *

FUDDLY_TUI_FNAME = 'fuddly_tui.tcss'

fuddly_tui_tcss = """
#status_area {
    height: 2;
    border-bottom: solid darkblue;
}

#status {
    height: 1;
    border: none;
    margin-right: 1;
    width: 3fr;
    content-align: right middle;
    tint: blue 20%;
}

#status_panel {
    width: 1fr;
    border: none;
}

#error_selector {
    min-width: 2;
    background: red 20%;
    margin-left: 1;
}

.small_button_status {
    min-width: 2;
    background: green 50%;
    color: azure;
    border-right: none;
    border-left: none;
}

#error_flag {
    margin-right: 1;
    margin-left: 1;
}

.no_error {
    background: green;
}

.hl_error {
    background: red;
}

#burst_flag {
    color: auto;
}

.burst_mode {
    background: orange;
}

.non_burst_mode {
    background: dodgerblue;
}

#monitor_flag {
    color: auto;
}

.monitor_mode {
    background: green;
}

.non_monitor_mode {
    background: darkred;
}

#global_area {
    box-sizing: border-box;
    height: 1fr;
    width: 100%;
}

#main_area {
    box-sizing: border-box;
    height: 1fr;
}

.main_shrink {
    width: 60%;
}

.main_full {
    width: 100%;
}

#middle_panel {
    height: auto;
    content-align: left middle;
}

#placeholder_middle_panel{
    width: 1fr;
}

#main_splitter {
    width: auto;
    content-align: right middle;
}

#button_panel {
    width: 1fr;
    content-align: left middle;
}

.small_button {
    min-width: 2;
    background: blue 50%;
    color: azure;
    border-right: solid;
    border-left: solid;
}

#right_button_panel {
    content-align: right middle;
    border: solid green
}

.small_button_alt {
    min-width: 2;
    background: green 50%;
    color: azure;
    border-right: solid;
    border-left: solid;
}

#b_enable_autoscroll_rpanel {
    display: none;
}

.as_disabled #b_disable_autoscroll_rpanel {
    display: none;
}

.as_disabled #b_enable_autoscroll_rpanel {
    display: block;
}

#help_zone {
    scrollbar-size: 1 1;
    box-sizing: border-box;
    width: 100%;
    border: solid green;
}

.help_hidden_mode {
    display: none;
}

.help_visible_mode {
    display: block;
}

#main_display {
    scrollbar-size: 1 1;
    box-sizing: border-box;
    text-wrap: wrap;
    text-overflow: fold;
    width: 100%;
    border: solid #008B8B;
}

.main_display_hidden_mode {
    height: 0%;
}

.main_display_visible_mode {
    height: 3fr;
}

#b_show_main_display {
    display: none;
}

.hide_main #b_hide_main_display {
    display: none;
}

.hide_main #b_show_main_display {
    display: block;
}

#b_hide_raw_display {
    display: none;
}

.show_raw #b_hide_raw_display {
    display: block;
}

.show_raw #b_show_raw_display {
    display: none;
}

#b_enable_autoscroll_main_disp {
    display: none;
}

.as_disabled_main #b_disable_autoscroll_main_disp {
    display: none;
}

.as_disabled_main #b_enable_autoscroll_main_disp {
    display: block;
}

#raw_display {
    scrollbar-size: 1 1;
    box-sizing: border-box;
    text-wrap: wrap;
    text-overflow: fold;
    width: 100%;
    border: solid #88C0D0;
}

.raw_display_hidden_mode {
    height: 0%;
}

.raw_display_visible_mode {
    height: 3fr;
}

#right_panel {
    scrollbar-size: 1 1;
}

.box {
    scrollbar-size: 1 1;
    height: 50%;
    border: solid green;
}

.hl_box {
    scrollbar-size: 1 1;
    height: 50%;
    border: heavy red;
}

#db_status {
    height: 3;
    border: solid blue 70%;
    content-align: right middle;
    tint: blue 20%;
}

#current_fmkdb {
    width: 1fr;
}

#db_dir_tree {
    scrollbar-size: 1 1;
    border: solid blue 70%;
    height: 1fr;
    width: 1fr;
}

#db_display {
    scrollbar-size: 1 1;
    border: solid blue 70%;
    height: 1fr;
    width: 4fr;
}
"""

new_tcss_selectors = [
    '#monitor_flag'
]
tcss_fname = os.path.join(config_folder, FUDDLY_TUI_FNAME)
write_tcss = False
if not os.path.isfile(tcss_fname):
    write_tcss = True
else:
    with open(tcss_fname, 'r') as f:
        read_tcss = f.read()
        for sel in new_tcss_selectors:
            if sel not in read_tcss:
                write_tcss = True
                break
if write_tcss:
    with open(tcss_fname, 'w') as f:
        f.write(fuddly_tui_tcss)


class RawDisplay(VerticalScroll):
    DEFAULT_CSS = """
    RawDisplay {
        overflow-y: auto;
        /* Reserve scrollbar space so text does not jump when lines are added */
        scrollbar-gutter: stable;
    }

    RawDisplay > #log_content {
        width: 100%;
        /* auto, so the child expands beyond the container as text is added */
        height: auto;
    }
    """

    def __init__(self, max_lines=None, **kwargs) -> None:
        super().__init__(**kwargs)
        self._text_buffer = Text()
        self.auto_scroll = True
        # TODO: limit self._text_buffer with provided max_lines

    def watch_scroll_y(self, old_value, new_value) -> None:
        super().watch_scroll_y(old_value, new_value)

        if self.auto_scroll and new_value > 0 and new_value - old_value < 0:
            self.auto_scroll = False
            # self.app.notify(f"Auto scroll disabled ({old_value} --> {new_value})")

        elif not self.auto_scroll and self.is_vertical_scroll_end and self.max_scroll_y > 0:
            # Note: self.max_scroll_y == 0 if not enough text to allow scrolling
            self.auto_scroll = True
            # self.app.notify(f"Auto scroll enabled ({old_value} --> {new_value})")

    def compose(self):
        yield Static(id="log_content")

    def write(self, text: Text | str, scroll_to_end: bool = True) -> None:
        if isinstance(text, Text):
            self._text_buffer.append_text(text)
        else:
            self._text_buffer.append(text)

        self._text_buffer.append("\n")

        content = self.query_one("#log_content", Static)
        content.update(self._text_buffer)

        # Wait until Textual recalculates container size before scrolling
        if self.auto_scroll and scroll_to_end:
            self.call_after_refresh(self.scroll_end, animate=False)

    def clear(self) -> None:
        self._text_buffer = Text()
        self.query_one("#log_content", Static).update(self._text_buffer)


class AltLogger(RawDisplay):

    def on_focus(self, event: events.Focus) -> None:
        # self.styles.border = ('solid', 'green')
        self.remove_class('hl_box')
        self.add_class('box', update=True)

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)


class MainDisplay(RichLog):

    def watch_scroll_y(self, old_value, new_value) -> None:
        super().watch_scroll_y(old_value, new_value)

        # Note: for the main display this scrolling event is generated
        #       not for the reason we want to stop scrolling
        # if (self.app._main_display_auto_scroll
        #         and new_value > 0 and new_value - old_value < 0):
        #     self.app._main_display_auto_scroll = False

        if (not self.app._main_display_auto_scroll
                and self.is_vertical_scroll_end and self.max_scroll_y > 0):
            self.app._main_display_auto_scroll = True

class VerticalSplitter(Static):
    """A draggable vertical divider that dynamically resizes a target widget."""

    DEFAULT_CSS = """
    VerticalSplitter {
        border: none;
        width: auto;
        height: 1;
    }
    VerticalSplitter:hover {
        background: $accent;
    }
    VerticalSplitter.dragging {
        background: $accent-lighten-1;
    }
    """

    def __init__(
            self,
            target: str,
            parent_ref_sz = None,
            min_size: int = 10,
            max_size: int | None = None,
            **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self.target_selector = target
        self.parent_ref_sz = parent_ref_sz
        self.min_size = min_size
        self.max_size = max_size
        self._dragging = False
        self._start_y = 0
        self._start_height = 0

    def on_mouse_down(self, event: events.MouseDown) -> None:
        if event.button != 1:  # Left-click only
            return
        self._dragging = True
        self.add_class("dragging")
        self.capture_mouse()

        self._start_y = event.screen_y
        target_widget = self.screen.query_one(self.target_selector)
        if self.parent_ref_sz:
            parent_ref_size_widget = self.screen.query_one(self.parent_ref_sz)
            self.parent_height = parent_ref_size_widget.size.height
        else:
            self.parent_height = self.screen.size.height

        self._start_height = target_widget.size.height
        event.stop()

    def on_mouse_move(self, event: events.MouseMove) -> None:
        if not self._dragging:
            return

        delta = event.screen_y - self._start_y
        target_widget = self.screen.query_one(self.target_selector)

        # Reserve space for the right panel and the splitter handle itself
        effective_max = self.parent_height - self.min_size - 1
        if self.max_size is not None:
            effective_max = min(self.max_size, effective_max)

        # Clamp height within allowable boundaries
        new_height = max(self.min_size, min(effective_max, self._start_height + delta))
        target_widget.styles.height = new_height
        event.stop()

    def on_mouse_up(self, event: events.MouseUp) -> None:
        if self._dragging:
            self._dragging = False
            self.remove_class("dragging")
            self.release_mouse()
            event.stop()


class ButtonPanel(HorizontalGroup):

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == 'b_enable_autoscroll_raw_disp':
            rlog = self.app.query_one('#raw_display')
            rlog.auto_scroll = True
            self.app.notify(f'auto-scroll [green]enabled[/] on [b]raw display[/]')
        elif event.button.id == 'b_disable_autoscroll_main_disp':
            self.add_class('as_disabled_main')
            self.app._main_display_auto_scroll = False
            self.app.notify(f'auto-scroll [red]disabled[/] on [b]main display[/]')
        elif event.button.id == 'b_enable_autoscroll_main_disp':
            self.remove_class('as_disabled_main')
            self.app._main_display_auto_scroll = True
            self.app.notify(f'auto-scroll [green]enabled[/] on [b]main display[/]')
        elif event.button.id == 'b_hide_raw_display':
            self.remove_class('show_raw')
            self.app._raw_display_hidden_by_user = True
            self.app.hide_raw_display()
        elif event.button.id == 'b_show_raw_display':
            self.add_class('show_raw')
            self.app.show_raw_display()
            # self.app._raw_display_hidden_by_user = False
        elif event.button.id == 'b_hide_main_display':
            self.add_class('hide_main')
            self.app._main_display_hidden_by_user = True
            self.app.hide_main_display()
        elif event.button.id == 'b_show_main_display':
            self.remove_class('hide_main')
            self.app.show_main_display()
            # self.app._main_display_hidden_by_user = False

    def compose(self):
        yield Button('hide main', id='b_hide_main_display', classes='small_button',
                     compact=True,
                     tooltip=Text('Hide the main display'))
        yield Button('show main', id='b_show_main_display', classes='small_button',
                     compact=True,
                     tooltip=Text('Show the main display'))
        yield Button('hide raw', id='b_hide_raw_display', classes='small_button',
                     compact=True,
                     tooltip=Text('Hide the raw display'))
        yield Button('show raw', id='b_show_raw_display', classes='small_button',
                     compact=True,
                     tooltip=Text('Show the raw display'))
        yield Button('!as main', id='b_disable_autoscroll_main_disp', classes='small_button',
                     compact=True,
                     tooltip=Text('Enable auto-scroll of the main display'))
        yield Button('as main', id='b_enable_autoscroll_main_disp', classes='small_button',
                     compact=True,
                     tooltip=Text('Enable auto-scroll of the main display'))
        yield Button('as raw', id='b_enable_autoscroll_raw_disp', classes='small_button',
                     compact=True,
                     tooltip=Text('Enable auto-scroll of the raw display'))


class RightButtonPanel(HorizontalGroup):

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == 'b_disable_autoscroll_rpanel':
            self.add_class('as_disabled')
            self.app._rpanel_stop_scrolling = True
            self.app.notify(f'auto-scroll [red]disabled[/] on [b]right panel[/]')
        elif event.button.id == 'b_enable_autoscroll_rpanel':
            self.remove_class('as_disabled')
            self.app._rpanel_stop_scrolling = False
            self.app.notify(f'auto-scroll [green]enabled[/] on [b]right panel[/]')

    def compose(self):
        yield Button('!as rpanel', id='b_disable_autoscroll_rpanel', classes='small_button_alt',
                     compact=True,
                     tooltip=Text('Disable the right panel auto-scroll'))
        yield Button('as rpanel', id='b_enable_autoscroll_rpanel', classes='small_button_alt',
                     compact=True,
                     tooltip=Text('Enable the right panel auto-scroll'))


class StatusPanel(HorizontalGroup):

    def on_select_changed(self, event: Select.Changed) -> None:
        # self.app.notify(f'selector: {event.value}')
        if isinstance(event.value, int):
            if self.app._raw_display_hidden:
                self.app.show_raw_display()
                self.app._button_panel.add_class('show_raw')
            self.app._raw_display.scroll_to(y=event.value, animate=False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == 'bs_clear_error':
            self.app._error_list = []
            self.app._error_selector.set_options(self.app._error_list)
            self.app._error_flag.remove_class('hl_error')
            self.app._error_flag.add_class('no_error')
            # self.app.notify(f'Clear error list')

    def compose(self):
        yield Label(' !mon ', id="monitor_flag", classes='non_monitor_mode')
        yield Label(' !burst ', id="burst_flag", classes='non_burst_mode')
        yield Button('clear', id='bs_clear_error', classes='small_button_status',
                     compact=True,
                     tooltip=Text('Clear errors'))
        yield Select(self.app._error_list,
                     prompt='select error',
                     allow_blank=True, id="error_selector", compact=True)
        yield Label('  ', id="error_flag", classes='no_error')


class FmkDBDirectoryTree(DirectoryTree):

    def filter_paths(self, paths: Iterable[Path]) -> Iterable[Path]:
        l = []
        for p in paths:
            if p.name.startswith('.'):
                continue
            elif p.is_dir():
                l.append(p)
            elif p.is_file() and p.name.endswith('.db'):
                l.append(p)
            else:
                pass

        return l


class FuddlyTUI(App):
    ANSICODE = 1
    BBCODE = 2

    # Textual configuration

    CSS_PATH = os.path.join(config_folder, "fuddly_tui.tcss")
    # DEFAULT_CSS = """
    # """

    ALLOW_SELECT = True

    BINDINGS = [
        ("a", "enable_autoscroll_rpanel", "auto-scroll enabled on right panel"),
        ("alt+a", "disable_autoscroll_rpanel", "auto-scroll disabled on right panel"),
        ("m", "show_main", "main display shown"),
        ("alt+m", "hide_main", "main display hidden"),
        ("r", "show_raw", "raw display shown"),
        ("alt+r", "hide_raw", "raw display hidden"),
        ("e", "scroll_end_rdisplay", "Scroll to the end of the raw display"),
    ]

    def action_enable_autoscroll_rpanel(self) -> None:
        bt: Button = self.query_one('#b_enable_autoscroll_rpanel')
        bt.action_press()

    def action_disable_autoscroll_rpanel(self) -> None:
        bt: Button = self.query_one('#b_disable_autoscroll_rpanel')
        bt.action_press()

    def action_scroll_end_rdisplay(self) -> None:
        self._raw_display.scroll_end(animate=False)

    def action_show_main(self) -> None:
        bt: Button = self.query_one('#b_show_main_display')
        bt.action_press()

    def action_hide_main(self) -> None:
        bt: Button = self.query_one('#b_hide_main_display')
        bt.action_press()

    def action_show_raw(self) -> None:
        bt: Button = self.query_one('#b_show_raw_display')
        bt.action_press()

    def action_hide_raw(self) -> None:
        bt: Button = self.query_one('#b_hide_raw_display')
        bt.action_press()


    def __init__(self, cmd_fifo, main_fifo_ansi, main_fifo_bbcode, basic_fifo,
                 status_fifo, help_fifo):
        super().__init__()
        self._cmd_fifo = cmd_fifo
        self._main_fifo_ansi = main_fifo_ansi
        self._main_fifo_bbcode = main_fifo_bbcode
        self._basic_fifo = basic_fifo
        self._status_fifo = status_fifo
        self._help_fifo = help_fifo
        self._cmd_re = re.compile(r'(\d+)\x00(.*?)\x00(.*?)\x00(.*?)\x00', flags=re.S)
        preamble_pattern = r'(.*' + Logger.PREAMBLE_PREFIX.replace('[', r'\[') + r')(.*)'
        epilogue_pattern = r'(.*' + Logger.EPILOGUE_PREFIX.replace('[', r'\[') + r')(.*)'
        self._sending_preample_re = re.compile(preamble_pattern, flags=re.S)
        self._sending_epilogue_re = re.compile(epilogue_pattern, flags=re.S)
        self._loggers_fd = {}
        self._loggers_fifo = {}
        self._status_msg = Text('')
        self._help_markup_mode = False
        self._main_display_markup_mode = False

        self._global_area = None
        self._raw_display = None
        self._right_panel = None
        self._right_area = None
        self._help_zone = None
        self._help_zone_hidden = True
        self._main_display = None
        self._main_display_auto_scroll = True
        self._raw_display_hidden = True
        self._raw_display_hidden_by_user = False
        self._main_display_hidden = False
        self._main_display_hidden_by_user = False
        self._previous_text_empty_lines = False
        self._previous_text_nb_added_empty_lines = 0
        self._previous_nb_lines_displayed = 0

        self._wait_for_epilogue = False

        self._rpanel_stop_scrolling = False

        self.fmkdb = None
        self._fmkdb_path = None

        self._standalone_app = not self._cmd_fifo

        self._error_list = []


    def on_ready(self) -> None:
        if not self._standalone_app:
            self.run_worker(self.update_text(), thread=False)


    def _launch_fmkdb_analysis(self, fmkdb_path=None, current=False):
        db_disp: RichLog = self.query_one("#db_display")
        db_status: Static = self.query_one("#db_status")

        self.fmkdb = Database(fmkdb_path=fmkdb_path)
        ok = self.fmkdb.start()
        if not ok:
            err_msg = f"[red]ERROR: invalid database![/] \\[{fmkdb_path}]"
            text = Text.from_markup(err_msg)

            return

        else:
            if current:
                path = f' \\[{fmkdb_path}]' if fmkdb_path is not None else ''
                text = Text.from_markup(f"[green]Current FmkDB selected[/]{path}")
            else:
                text = Text.from_markup(f"[green]FmkDB selected[/]: {fmkdb_path}")

        db_status.update(text)

        raw_impact_analysis = False
        fbk_src = None
        fbk_status_formula = '? < 0'
        min_rec_sz = 3
        verbose = True
        prj_name = None

        ret = self.fmkdb.get_db_analysis(
            prj_name=prj_name, fbk_src=fbk_src, fbk_status_formula=fbk_status_formula,
            verbose=verbose,
            op_record_min_size = min_rec_sz,
            raw_analysis=raw_impact_analysis,
            colorized=True)

        self.fmkdb.stop()
        self.fmkdb = None

        if ret is None:
            db_status.update(f"[red]ERROR: incompatible database for analysis![/] \\[{fmkdb_path}]")
        else:
            db_disp.clear()
            _, _, sc_rec_str, op_rec_str = ret
            db_disp.write(Text.from_ansi(sc_rec_str+'\n'))
            db_disp.write(Text.from_ansi(op_rec_str+'\n'))


    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == 'current_fmkdb':
            self._launch_fmkdb_analysis(fmkdb_path=self._fmkdb_path, current=True)

    def on_directory_tree_file_selected(self, event):
        path: Path = event.path
        if not path.is_file():
            return

        self._launch_fmkdb_analysis(fmkdb_path=path)


    def compose(self):
        with TabbedContent():
            if not self._standalone_app:
                with TabPane('dashboard', id='f_dashboard'):
                    yield Vertical(
                        Horizontal(
                            Static(Text.from_markup(f'[white]Wait for status...[/]'), id="status",
                                   classes='box', expand=True),
                            StatusPanel(id="status_panel"),
                            id="status_area"
                        ),
                        Horizontal(
                            Vertical(
                                MainDisplay(id='main_display', classes='main_display_visible_mode',
                                        max_lines=20000,
                                        wrap=True, auto_scroll=False),
                                Horizontal(
                                    Static('', id='placeholder_middle_panel'),
                                    VerticalSplitter(target='#main_display', parent_ref_sz='#main_area',
                                                     content=Text.from_markup(f' :arrow_backward:[bold]-[/]:arrow_forward: '),
                                                     id='main_splitter'),
                                    ButtonPanel(id="button_panel"),
                                    id="middle_panel"
                                ),
                                RawDisplay(id='raw_display', classes='raw_display_hidden_mode',
                                           max_lines=50000),
                                id="main_area"
                            ),
                            id='global_area'
                        )
                    )
            with TabPane('analyzer', id='f_analyzer'):
                yield Vertical(
                    Static(Text.from_markup(f'FmkDB Analyzer'), id="db_status", classes='box',
                           expand=True),
                    Horizontal(
                        Vertical(
                            Button('Current FmkDB', id='current_fmkdb'),
                            FmkDBDirectoryTree(Path(os.path.expanduser('~')),
                                               id='db_dir_tree'),
                        ),
                        RichLog(id='db_display'),
                    )
                )

    async def _process_command(self, cmd_msg, epobj):
        parsed = self._cmd_re.match(cmd_msg)
        self._status_msg = Text('')
        if parsed:
            cmd = int(parsed.group(1))
            if cmd == RichTerm.CMD_NEW_LOG_PANEL:
                # add log panel
                fifo = parsed.group(2)
                if not fifo:
                    return
                mode = parsed.group(3)
                title = parsed.group(4)

                markup_mode = True if mode == 'm' else False

                try:
                    new_fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
                except FileNotFoundError:
                    self._status_msg = Text.from_markup(
                        f'[b red]New communicated fifo is not found \\[[/][i]{fifo}[/][b red]][/]')
                else:
                    rlog_id = fifo.split('/')[-1]
                    title = title.replace('[', r'\[')
                    self._loggers_fd[new_fd] = ('#' + rlog_id, title, markup_mode)
                    self._loggers_fifo[rlog_id] = new_fd
                    epobj.register(new_fd, select.EPOLLIN | select.EPOLLHUP)

                    self._status_msg = Text.from_ansi(f'New fifo registered: {fifo}')

            elif cmd == RichTerm.CMD_RM_LOG_PANEL:
                # remove log panel
                fifo = parsed.group(2)

                rlog_id = fifo.split('/')[-1]
                fd = self._loggers_fifo.get(rlog_id)
                if fd:
                    epobj.unregister(fd)
                    try:
                        await self.query_one('#' + rlog_id).remove()
                    except NoMatches:
                        pass
                    finally:
                        del self._loggers_fifo[rlog_id]
                        del self._loggers_fd[fd]
                        if self._right_area and not self._loggers_fd:
                            # await self._right_panel.remove()
                            await self._right_area.remove()
                            self.expand_main_area()
                            # self._main_area.styles.width = '100%'
                            self._right_panel = None
                            self._right_area = None
                            self._error_list = []
                            self._bt_clear_errors.action_press()

            elif cmd == RichTerm.CMD_HELP_MODE:
                mode = parsed.group(2)

                if mode == 'm': # markup mode
                    self._help_markup_mode = True
                else:
                    self._help_markup_mode = False

            elif cmd == RichTerm.CMD_HELP_HIDE:
                if self._help_zone:
                    # self._help_zone.remove()
                    # self._help_zone = None
                    self._help_zone.remove_class('help_visible_mode')
                    self._help_zone.add_class('help_hidden_mode', update=True)
                    self._help_zone_hidden = True

            elif cmd == RichTerm.CMD_MAIN_DISPLAY_MODE:
                mode = parsed.group(2)

                if mode == 'm': # markup mode
                    self._main_display_markup_mode = True
                else:
                    self._main_display_markup_mode = False

            elif cmd == RichTerm.CMD_RAW_DISPLAY_HIDE:
                if self._raw_display:
                    self._raw_display.clear()
                    self._raw_display.remove_class('raw_display_visible_mode')
                    self._raw_display.add_class('raw_display_hidden_mode', update=True)
                    self._raw_display_hidden = True

            elif cmd == RichTerm.CMD_FMKDB_CURRENT:
                fmkdb_path = parsed.group(2)
                # self.app.notify(f'fmkdb path: {fmkdb_path}')
                self._fmkdb_path = fmkdb_path

            elif cmd == RichTerm.CMD_STATUS_FLAGS:
                bitmap = int(parsed.group(2))
                burst = bitmap & (1 << RichTerm.ST_FLAGS_BURST)
                new_error = bitmap & (1 << RichTerm.ST_FLAGS_NEW_ERROR)
                err_info = parsed.group(3) if new_error else ''
                monitor_mode = bitmap & (1 << RichTerm.ST_FLAGS_MONITOR)

                if burst:
                    self._burst_flag.update(' burst ')
                    self._burst_flag.remove_class('non_burst_mode')
                    self._burst_flag.add_class('burst_mode')
                else:
                    self._burst_flag.update(' !burst ')
                    self._burst_flag.remove_class('burst_mode')
                    self._burst_flag.add_class('non_burst_mode')

                if new_error:
                    self._error_flag.remove_class('no_error')
                    self._error_flag.add_class('hl_error')
                    raw_display_line = int(self._raw_display.max_scroll_y)
                    if len(self._error_list) < 20:
                        self._error_list.append((err_info, raw_display_line))
                        self._error_selector.set_options(self._error_list)
                    elif len(self._error_list) == 20:
                        self._error_list.append(('...', raw_display_line))
                        self._error_selector.set_options(self._error_list)
                    else:
                        self.app.notify(title='New error', message='Not added to the selector (no more place)')

                    self.app._error_flag.add_class('hl_error')

                if monitor_mode:
                    self._monitor_flag.update(' mon ')
                    self._monitor_flag.remove_class('non_monitor_mode')
                    self._monitor_flag.add_class('monitor_mode')
                else:
                    self._monitor_flag.update(' !mon ')
                    self._monitor_flag.remove_class('monitor_mode')
                    self._monitor_flag.add_class('non_monitor_mode')

                # self.app.notify(f'burst: {burst}, error: {error} ({err_info})')

            else:
                self._status_msg = Text.from_ansi(f'Unknown Command: {cmd}')
        else:
            self._status_msg = Text.from_ansi(f'Command Parsing Error: {cmd_msg}')

    def _remove_empty_lines_from_main_display(self):

        if self._previous_text_empty_lines:
            rlog = self._main_display
            self._previous_text_empty_lines = False
            rlog.lines = rlog.lines[:-self._previous_text_nb_added_empty_lines]
            rlog.virtual_size = Size(rlog.virtual_size.width, len(rlog.lines))
            rlog.clear_cached_dimensions()

            return True

        else:
            return False

    def show_raw_display(self):
        self._raw_display.remove_class('raw_display_hidden_mode')
        self._raw_display.add_class('raw_display_visible_mode', update=True)
        self._raw_display_hidden = False
        self._raw_display_hidden_by_user = False

    def hide_raw_display(self):
        self._raw_display.remove_class('raw_display_visible_mode')
        self._raw_display.add_class('raw_display_hidden_mode', update=True)
        self._raw_display_hidden = True

    def show_main_display(self):
        # self._main_display.remove_class('main_display_hidden_mode')
        # self._main_display.add_class('main_display_visible_mode', update=True)
        self._main_display_hidden = False
        self._main_display_hidden_by_user = False
        # TODO: clean this up
        #  Because of VerticalSplitter using the reactive attribute height
        #  the remove_class()/add_class() actions does not work anymore.
        #  We are stuck with using the reactive attribute height
        self._main_display.styles.height = '3fr'

    def hide_main_display(self):
        # self._main_display.remove_class('main_display_visible_mode')
        # self._main_display.add_class('main_display_hidden_mode', update=True)
        self._main_display_hidden = True
        self._main_display.styles.height = 0

    def show_help_zone(self):
        self._help_zone.remove_class('help_hidden_mode')
        self._help_zone.add_class('help_visible_mode', update=True)
        self._help_zone_hidden = False

    def hide_help_zone(self):
        self._help_zone.remove_class('help_visible_mode')
        self._help_zone.add_class('help_hidden_mode', update=True)
        self._help_zone_hidden = True

    def shrink_main_area(self):
        self._main_area.remove_class('main_full')
        self._main_area.add_class('main_shrink')

    def expand_main_area(self):
        self._main_area.remove_class('main_shrink')
        self._main_area.add_class('main_full')

    async def update_text(self) -> None:
        self._status_wdg: Static = self.query_one("#status")
        self._status_msg.stylize('bold')
        self._global_area = self.query_one("#global_area")
        self._main_area = self.query_one("#main_area")
        self._main_display: RichLog = self.query_one("#main_display")
        self._raw_display: RichLog = self.query_one("#raw_display")
        self._button_panel = self.query_one("#button_panel")

        epobj = None
        self._button_panel.styles.align = ("right", "middle")
        self._raw_display.border_title = 'raw display'
        self._raw_display_hidden = True
        self._main_display_hidden = False

        self._bt_clear_errors = self.query_one("#bs_clear_error")
        self._error_selector: Select = self.query_one("#error_selector")
        self._error_flag = self.query_one("#error_flag")
        self._burst_flag = self.query_one("#burst_flag")
        self._monitor_flag = self.query_one("#monitor_flag")

        try:
            epobj = select.epoll()
            if self._cmd_fifo:
                fd_cmd = os.open(self._cmd_fifo, os.O_RDONLY | os.O_NONBLOCK)
                epobj.register(fd_cmd, select.EPOLLIN | select.EPOLLHUP)
            else:
                fd_cmd = None
            if self._main_fifo_ansi:
                fd_ansi = os.open(self._main_fifo_ansi, os.O_RDONLY | os.O_NONBLOCK)
                epobj.register(fd_ansi, select.EPOLLIN | select.EPOLLHUP)
            else:
                fd_ansi = None
            if self._main_fifo_bbcode:
                fd_bbcode = os.open(self._main_fifo_bbcode, os.O_RDONLY | os.O_NONBLOCK)
                epobj.register(fd_bbcode, select.EPOLLIN | select.EPOLLHUP)
            else:
                fd_bbcode = None
            if self._basic_fifo:
                fd_main = os.open(self._basic_fifo, os.O_RDONLY | os.O_NONBLOCK)
                epobj.register(fd_main, select.EPOLLIN | select.EPOLLHUP)
            else:
                fd_main = None
            if self._status_fifo:
                fd_status = os.open(self._status_fifo, os.O_RDONLY | os.O_NONBLOCK)
                epobj.register(fd_status, select.EPOLLIN | select.EPOLLHUP)
            else:
                fd_status = None
            if self._help_fifo:
                fd_help = os.open(self._help_fifo, os.O_RDONLY | os.O_NONBLOCK)
                epobj.register(fd_help, select.EPOLLIN | select.EPOLLHUP)
            else:
                fd_help = None

            if (fd_ansi is None and fd_bbcode is None and fd_main is None and fd_status is None
                    and fd_cmd is None and fd_help is None):
                return

            while True:
                await asyncio.sleep(0)

                evts = epobj.poll(timeout=1)
                for fd, evt in evts:
                    await asyncio.sleep(0)

                    if evt & select.EPOLLIN:
                        if fd == fd_cmd:
                            cmd_msgs = ''
                            data = 'INIT'
                            while data:
                                try:
                                    data = os.read(fd, 128).decode('latin_1')
                                except BlockingIOError:
                                    data = ''
                                else:
                                    cmd_msgs += data
                            cmd_msg_list = cmd_msgs.split('\n')
                            for cmd_msg in cmd_msg_list:
                                if cmd_msg:
                                    await self._process_command(cmd_msg, epobj)
                                    if self._status_msg:
                                        self._status_wdg.update(self._status_msg)

                        elif fd in self._loggers_fd:
                            text = ''
                            data = 'INIT'
                            while data:
                                try:
                                    data = os.read(fd, 512).decode('latin_1')
                                except BlockingIOError:
                                    # await asyncio.sleep(0.05)
                                    data = ''
                                else:
                                    text += data

                            w_id, title, markup_mode = self._loggers_fd[fd]
                            self._status_wdg.update(Text.from_markup(f'[green]Receive data from:[/] [b i]{title}[/]'))
                            if markup_mode:
                                text = Text.from_markup(text)
                            else:
                                text = Text.from_ansi(text)

                            if text:
                                if not self._right_area:
                                    self._right_area = Vertical()
                                    await self._global_area.mount(self._right_area)
                                    self._right_panel = VerticalScroll(id="right_panel")
                                    await self._right_area.mount(self._right_panel)
                                    await self._right_area.mount(RightButtonPanel(id="right_button_panel"))
                                    # self._main_area.styles.width = '60%'
                                    self.shrink_main_area()

                                try:
                                    rlog = self.query_one(w_id)
                                except NoMatches:
                                    rlog = AltLogger(max_lines=10000,
                                                     id=w_id[1:], classes='box')
                                    rlog.border_title = title
                                    await self._right_panel.mount(rlog)

                                rlog.remove_class('box')
                                rlog.add_class('hl_box', update=True)
                                if not self._rpanel_stop_scrolling:
                                    rlog.scroll_visible()
                                rlog.write(text)

                        elif fd == fd_status:
                            status_msgs = ''
                            data = 'INIT'
                            while data:
                                try:
                                    data = os.read(fd, 128).decode()
                                except BlockingIOError:
                                    data = ''
                                else:
                                    status_msgs += data

                            status_msg_list = status_msgs.split('\x00')
                            for st_msg in status_msg_list:
                                if st_msg:
                                    text = Text.from_markup(st_msg)
                                    text.stylize('bold')
                                    self._status_wdg.update(text)
                                    # self.app.notify(text)

                        elif fd == fd_help:
                            text = ''
                            data = 'INIT'
                            while data:
                                try:
                                    data = os.read(fd, 256).decode()
                                except BlockingIOError:
                                    data = ''
                                else:
                                    text += data

                            if not self._help_zone:
                                self._help_zone = RichLog(id='help_zone', classes='help_visible_mode',
                                                          auto_scroll=False, max_lines=1000)
                                self._help_zone.border_title = 'help'
                                await self._main_area.mount(self._help_zone, after=self._raw_display)
                                self._help_zone_hidden = False

                            if self._help_markup_mode:
                                text = Text.from_markup(text)
                            else:
                                text = Text.from_ansi(text)

                            if text:
                                if self._help_zone_hidden:
                                    self.show_help_zone()

                                self._help_zone.clear()
                                self._help_zone.write(text)

                        elif fd == fd_main:
                            rtext = ''
                            data = 'INIT'
                            while data:
                                try:
                                    data = os.read(fd, 512).decode('latin_1')
                                except BlockingIOError:
                                    data = ''
                                else:
                                    rtext += data

                            if self._main_display_hidden and not self._main_display_hidden_by_user:
                                self.show_main_display()

                            if not self._help_zone_hidden:
                                self.hide_help_zone()

                            # lf = rtext.find('\n')
                            # if lf != -1 and lf < 20:
                            #     for c in rtext[:lf]:
                            #         if ord(c) > 0x20:
                            #             break
                            #     else:
                            #         self.app.notify('lf replaced')
                            #         rtext = rtext.replace('\n', '')

                            # self.app.notify(f'text: {repr(text[:10])}')
                            obj = self._sending_epilogue_re.match(rtext)
                            if obj:
                                epilogue_detected = True
                            else:
                                epilogue_detected = False

                            obj = self._sending_preample_re.match(rtext)
                            if obj:
                                nb_lines_till_preamble = obj.group(1).count('\n') # including preamble
                                total_nb_lines = obj.group(0).count('\n')
                                nb_lines_after_preamble = total_nb_lines - nb_lines_till_preamble
                                if nb_lines_till_preamble > 0:
                                    nb_lines_before_preamble = nb_lines_till_preamble - 1
                                else:
                                    # BUG?
                                    raise NotImplementedError
                                if nb_lines_after_preamble == 0:
                                    text_is_only_preamble = True
                                    text_is_preamble_and_more = False
                                else:
                                    text_is_only_preamble = False
                                    text_is_preamble_and_more = True
                            else:
                                nb_lines_before_preamble = 0
                                nb_lines_after_preamble = 0
                                text_is_only_preamble = False
                                text_is_preamble_and_more = False

                            preamble_detected = text_is_preamble_and_more or text_is_only_preamble

                            if self._main_display_markup_mode:
                                text = Text.from_markup(rtext, overflow='fold')
                            else:
                                text = Text.from_ansi(rtext, no_wrap=False, overflow='fold')

                            if text:
                                # self._raw_display.write(Text(repr(rtext[:20])+' ... '+repr(rtext[-20:])))
                                self._main_display.auto_scroll = False
                                available_nb_lines = self._main_display.scrollable_content_region.height
                                virtual_size = self._main_display.virtual_size.height


                                lines_removed = self._remove_empty_lines_from_main_display()
                                self._main_display.refresh(layout=True)
                                await self._main_display.wait_for_refresh()

                                initial_nb_lines = len(self._main_display.lines)
                                self._main_display.write(text)
                                new_nb_lines = len(self._main_display.lines)

                                added_nb_lines = new_nb_lines - initial_nb_lines

                                if preamble_detected:
                                    if not epilogue_detected:
                                        self._wait_for_epilogue = True
                                    nb_lines_to_display = added_nb_lines - nb_lines_before_preamble
                                    # final_nb_lines_to_display = self._previous_nb_lines_displayed + nb_lines_to_display

                                    if available_nb_lines < nb_lines_to_display:
                                        move_up = initial_nb_lines + nb_lines_before_preamble + 1
                                        if self._main_display_auto_scroll:
                                            self._main_display.scroll_to(y=move_up, animate=False)
                                        # self.app.notify(f'1.1 preamble detected - case (1)\n'
                                        #                 f'y:{self._main_display.scroll_y}\n'
                                        #                 f'max_y:{self._main_display.max_scroll_y}\n'
                                        #                 f'init_nb_l:{initial_nb_lines}\n'
                                        #                 f'new_nb_l:{new_nb_lines}\n'
                                        #                 f'avail_nb_l:{available_nb_lines}\n',
                                        #                 timeout=30)

                                    else:
                                        # self.app.notify(f'1.2 preamble detected - case (2)')
                                        nb_empty_lines = available_nb_lines - nb_lines_to_display
                                        empty_lines = '\n' * nb_empty_lines
                                        self._main_display.write(Text(empty_lines))
                                        self._previous_text_empty_lines = True
                                        self._previous_text_nb_added_empty_lines = nb_empty_lines + 1
                                        # TODO: understand why +1 is necessary because of the write?
                                        if self._main_display_auto_scroll:
                                            self._main_display.scroll_end(animate=False)

                                    self._previous_nb_lines_displayed = nb_lines_after_preamble + 1 # +1 to count the preamble line

                                else:
                                    if epilogue_detected:
                                        self._wait_for_epilogue = False
                                        # assumption: preamble is already displayed

                                        nb_lines_to_display = self._previous_nb_lines_displayed + added_nb_lines
                                        if available_nb_lines < nb_lines_to_display:
                                            # self.app.notify(f'2.1 epilogue detected (no preamble) - case (1)\n'
                                            #                 f'y:{self._main_display.scroll_y}, '
                                            #                 f'max_y:{self._main_display.max_scroll_y}, init:{initial_nb_lines},'
                                            #                 f'empty: {self._previous_text_nb_added_empty_lines}',
                                            #                 timeout=10)
                                            if lines_removed:
                                                # move_up = initial_nb_lines - self._previous_text_nb_added_empty_lines - 1
                                                if self._main_display_auto_scroll:
                                                    self._main_display.scroll_relative(
                                                        y=self._previous_text_nb_added_empty_lines, animate=False)
                                                    # self._main_display.scroll_to(y=move_up, animate=False)
                                            else:
                                                pass

                                            self._previous_text_empty_lines = False
                                            self._previous_text_nb_added_empty_lines = 0

                                        else:
                                            # self.app.notify(f'2.2 epilogue detected (no preamble) - case (2)')
                                            nb_empty_lines = available_nb_lines - nb_lines_to_display - 1
                                            # TODO: understand why -1 is necessary because of the write('\n...')
                                            empty_lines = '\n' * nb_empty_lines
                                            self._main_display.write(Text(empty_lines))
                                            self._previous_text_empty_lines = True
                                            self._previous_text_nb_added_empty_lines = nb_empty_lines
                                            if self._main_display_auto_scroll:
                                                self._main_display.scroll_end(animate=False)

                                        self._previous_nb_lines_displayed = 0

                                    else:
                                        if self._wait_for_epilogue:
                                            nb_lines_to_display = self._previous_nb_lines_displayed + added_nb_lines + 1
                                            self._previous_nb_lines_displayed = nb_lines_to_display
                                        else:
                                            nb_lines_to_display = added_nb_lines
                                            self._previous_nb_lines_displayed = 0

                                        if available_nb_lines < nb_lines_to_display:
                                            if self._wait_for_epilogue:
                                                # self.app.notify(f'A. no preamble/epilogue - case (1)')
                                                if lines_removed:
                                                    if self._main_display_auto_scroll:
                                                        self._main_display.scroll_relative(
                                                            y=self._previous_text_nb_added_empty_lines, animate=False)
                                                else:
                                                    pass
                                            else:
                                                move_up = initial_nb_lines + 1
                                                if self._main_display_auto_scroll:
                                                    self._main_display.scroll_to(y=move_up, animate=False)

                                            self._previous_text_empty_lines = False
                                            self._previous_text_nb_added_empty_lines = 0

                                        else:
                                            # if self._wait_for_epilogue:
                                            #     self.app.notify(f'B. no preamble/epilogue - case (2)')
                                            nb_empty_lines = available_nb_lines - nb_lines_to_display
                                            empty_lines = '\n' * nb_empty_lines
                                            self._main_display.write(Text(empty_lines))
                                            self._previous_text_empty_lines = True
                                            self._previous_text_nb_added_empty_lines = nb_empty_lines
                                            if self._main_display_auto_scroll:
                                                self._main_display.scroll_end(animate=False)

                                # self.app.notify(f'y:{self._main_display.scroll_y}\n'
                                #                 f'max_y:{self._main_display.max_scroll_y}\n'
                                #                 f'init_nb_l:{initial_nb_lines}\n'
                                #                 f'new_nb_l:{new_nb_lines}\n'
                                #                 f'avail_nb_l:{available_nb_lines}\n'
                                #                 f'virtual_size:{virtual_size}\n',
                                #                 title='stats',
                                #                 timeout=40)


                        elif fd in (fd_ansi, fd_bbcode):
                            text = ''
                            data = 'INIT'
                            while data:
                                try:
                                    data = os.read(fd, 512).decode('latin_1')
                                except BlockingIOError:
                                    # await asyncio.sleep(0.05)
                                    data = ''
                                else:
                                    text += data

                            if self._raw_display_hidden and not self._raw_display_hidden_by_user:
                                self.show_raw_display()
                                self._button_panel.add_class('show_raw')

                            if fd == fd_ansi:
                                text = Text.from_ansi(text, no_wrap=False, overflow='fold')
                            else:
                                text = Text.from_markup(text, overflow='fold')

                            if text:
                                self._raw_display.write(text)
                        else:
                            pass

                    elif evt & select.EPOLLHUP:
                        await asyncio.sleep(0.1)

                    else:
                        error_msg = Text.from_markup(f'Unknown epoll() event: {evt}')
                        self._status_wdg.update(error_msg)

                    # hack to force a redraw without playing with the focus
                    # it is necessary to bypass textual redraw optimizations
                    self._main_display.toggle_class("-engine-refresh-trigger")
                    self._main_display.refresh(layout=True)
                    await self._main_display.wait_for_refresh()

        finally:
            if epobj:
                epobj.close()
            error_msg = Text.from_markup(f'Exit from [i]epoll()[/] loop!')
            self._status_wdg.update(error_msg)




def start(args: argparse.Namespace):
    main_fifo_ansi = args.main_fifo_ansi
    main_fifo_bbcode = args.main_fifo_bbcode
    basic_fifo = args.basic_fifo
    status_fifo = args.status_fifo
    cmd_fifo = args.cmd_fifo
    help_fifo = args.help_fifo

    console = Console(record=True, width=200)

    app = FuddlyTUI(cmd_fifo, main_fifo_ansi, main_fifo_bbcode, basic_fifo,
                    status_fifo, help_fifo)
    try:
        app.run()
    except:
        console.print_exception()
    finally:
        if app.fmkdb:
            app.fmkdb.stop()
    # time.sleep(100)
    return
