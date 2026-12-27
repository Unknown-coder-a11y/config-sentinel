import re

import pytest

from configsentinel.actions import REGISTRY, UNIT_PATTERN, Action

MUTATING = {
    "stop", "start", "restart", "reload", "enable", "disable", "mask", "kill",
    "delete", "flush", "set", "add", "down", "-s", "-c", "-g",
}
SHELL_CHARS = set(";|&$`<>()*?\\\"'\n \t")
PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def test_ids_match_keys():
    for key, action in REGISTRY.items():
        assert key == action.id


def test_binaries_are_bare_names():
    for action in REGISTRY.values():
        assert "/" not in action.binary, action.id
        assert action.binary != "sudo", f"{action.id}: sudo is added by the runner"


def test_no_shell_metacharacters_in_fixed_arguments():
    for action in REGISTRY.values():
        for arg in action.args:
            fixed = PLACEHOLDER.sub("", arg)
            assert not (set(fixed) & SHELL_CHARS), (action.id, arg)


def test_no_state_changing_verbs():
    for action in REGISTRY.values():
        assert not (set(action.args) & MUTATING), action.id


def test_placeholders_and_params_match_exactly():
    for action in REGISTRY.values():
        used = {name for arg in action.args for name in PLACEHOLDER.findall(arg)}
        assert used == set(action.params), action.id


def test_sudo_actions_take_no_parameters():
    # Keeps sudoers rules exact: a parameterised sudo command cannot be pinned down.
    for action in REGISTRY.values():
        if action.use_sudo:
            assert not action.params, action.id


def test_every_action_has_a_bounded_runtime_and_output():
    for action in REGISTRY.values():
        assert 0 < action.timeout <= 30, action.id
        assert 0 < action.max_output <= 1_000_000, action.id


def test_registry_cannot_be_mutated():
    with pytest.raises(TypeError):
        REGISTRY["evil"] = Action(id="evil", binary="rm")  # type: ignore[index]


@pytest.mark.parametrize("value", ["nginx", "ssh", "sshd", "systemd-resolved", "getty@tty1.service"])
def test_valid_unit_names(value):
    assert UNIT_PATTERN.fullmatch(value)
    assert REGISTRY["service.state"].render({"unit": value}) == ("is-active", value)


@pytest.mark.parametrize(
    "value",
    [
        "", "-x", "--all", "nginx; rm -rf /", "nginx && id", "a b", "../x", "nginx\n",
        "NGINX", "$(id)", "`id`", "x" * 65, "1nginx", "nginx|cat",
    ],
)
def test_invalid_unit_names_are_rejected(value):
    with pytest.raises(ValueError):
        REGISTRY["service.state"].render({"unit": value})


@pytest.mark.parametrize("bad", [{}, {"unit": "nginx", "extra": "x"}, {"other": "nginx"}])
def test_wrong_parameter_sets_are_rejected(bad):
    with pytest.raises(ValueError):
        REGISTRY["service.state"].render(bad)


def test_non_string_parameter_is_rejected():
    with pytest.raises(ValueError):
        REGISTRY["service.state"].render({"unit": 5})  # type: ignore[dict-item]


def test_actions_without_params_reject_any_param():
    with pytest.raises(ValueError):
        REGISTRY["verify.nginx_syntax"].render({"unit": "nginx"})