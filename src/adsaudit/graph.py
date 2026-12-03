"""Privilege graph.

Group nesting is where AD privilege actually lives, and where exports are hardest
to read by hand. A user who is "just" in Helpdesk is a Domain Admin if Helpdesk is
nested into a group that is nested into Domain Admins — and that is invisible in a
flat CSV.

This module resolves effective membership transitively and finds the shortest
chain from any principal to a privileged group, so a finding can show *why* rather
than just *that*.
"""

from __future__ import annotations

from collections import deque

from adsaudit.models import PRIVILEGED_GROUPS, Directory

__all__ = ["PrivilegeGraph", "short_name"]


def short_name(value: str) -> str:
    """'CN=Domain Admins,CN=Users,DC=x' → 'domain admins'."""
    text = value.strip()
    if text.upper().startswith("CN="):
        text = text.split(",", 1)[0][3:]
    return text.strip().lower()


class PrivilegeGraph:
    """Directed graph of "is a member of" edges, child → parent."""

    def __init__(self, directory: Directory) -> None:
        self.directory = directory
        self.parents: dict[str, set[str]] = {}
        self._build()

    # -- construction -------------------------------------------------------

    def _build(self) -> None:
        for group in self.directory.groups.values():
            node = short_name(group.sam)
            for member in group.members:
                self.parents.setdefault(short_name(member), set()).add(node)
            for parent in group.member_of:
                self.parents.setdefault(node, set()).add(short_name(parent))

        for user in self.directory.users.values():
            node = short_name(user.sam)
            for parent in user.member_of:
                self.parents.setdefault(node, set()).add(short_name(parent))

        for computer in self.directory.computers.values():
            node = short_name(computer.sam)
            for parent in computer.member_of:
                self.parents.setdefault(node, set()).add(short_name(parent))

    # -- queries ------------------------------------------------------------

    @property
    def privileged_groups(self) -> set[str]:
        """Privileged groups that actually exist in this directory."""
        present = {short_name(name) for name in self.directory.groups}
        return {name for name in PRIVILEGED_GROUPS if name in present}

    def path_to_privileged(self, principal: str, max_depth: int = 8) -> list[str] | None:
        """Shortest chain of group names from ``principal`` to a privileged group."""
        start = short_name(principal)
        target_groups = self.privileged_groups
        if not target_groups:
            return None
        if start in target_groups:
            return [start]

        queue: deque[tuple[str, list[str]]] = deque([(start, [start])])
        seen = {start}

        while queue:
            node, path = queue.popleft()
            if len(path) > max_depth:
                continue
            for parent in sorted(self.parents.get(node, ())):
                if parent in seen:
                    continue
                if parent in target_groups:
                    return [*path, parent]
                seen.add(parent)
                queue.append((parent, [*path, parent]))

        return None

    def is_privileged(self, principal: str) -> bool:
        return self.path_to_privileged(principal) is not None

    def effective_members(self, group: str) -> set[str]:
        """All principals that reach ``group`` through any nesting depth."""
        target = short_name(group)
        children: dict[str, set[str]] = {}
        for child, parents in self.parents.items():
            for parent in parents:
                children.setdefault(parent, set()).add(child)

        members: set[str] = set()
        queue: deque[str] = deque([target])
        seen = {target}

        while queue:
            node = queue.popleft()
            for child in children.get(node, ()):
                if child in seen:
                    continue
                seen.add(child)
                members.add(child)
                queue.append(child)

        return members

    def direct_members(self, group: str) -> set[str]:
        target = short_name(group)
        return {short_name(m) for m, parents in self.parents.items() if target in parents}

    def nested_groups(self) -> list[tuple[str, str, list[str]]]:
        """(group, privileged group, path) for groups nested into privileged ones."""
        found: list[tuple[str, str, list[str]]] = []
        for group in self.directory.groups:
            path = self.path_to_privileged(group)
            if path and len(path) > 1:
                found.append((short_name(group), path[-1], path))
        return found
