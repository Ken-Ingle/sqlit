"""Tests for ConnectionManager credential population.

The TUI always routes credential loading through ConnectionManager
(via ConnectionFlow when connection_manager is set). password_command
must run on that path — otherwise saved connections using
``--password-command 'printenv …'`` connect with no password.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from sqlit.core.connection_manager import ConnectionManager
from sqlit.domains.connections.app.connection_flow import ConnectionFlow
from sqlit.domains.connections.domain.password_command import PasswordCommandError
from tests.helpers import ConnectionConfig


def _manager(*, db_password: str | None = None, ssh_password: str | None = None) -> ConnectionManager:
    services = MagicMock()
    services.credentials_service.get_password.return_value = db_password
    services.credentials_service.get_ssh_password.return_value = ssh_password
    return ConnectionManager(services)


class TestPopulateCredentialsPasswordCommand:
    @patch(
        "sqlit.domains.connections.domain.password_command.run_password_command",
        return_value="from-env",
    )
    def test_runs_password_command_when_keyring_empty(self, mock_run: MagicMock) -> None:
        manager = _manager(db_password=None)
        config = ConnectionConfig(
            name="prod",
            db_type="mssql",
            server="example.database.windows.net",
            username="iris_c_admin",
            password=None,
            password_command="printenv TASKDB_PROD_PASSWORD",
        )

        manager.populate_credentials(config)

        mock_run.assert_called_once_with("printenv TASKDB_PROD_PASSWORD")
        assert config.tcp_endpoint is not None
        assert config.tcp_endpoint.password == "from-env"

    @patch("sqlit.domains.connections.domain.password_command.run_password_command")
    def test_keyring_password_wins_over_command(self, mock_run: MagicMock) -> None:
        manager = _manager(db_password="keyring-secret")
        config = ConnectionConfig(
            name="prod",
            db_type="mssql",
            server="example.database.windows.net",
            username="user",
            password=None,
            password_command="printenv TASKDB_PROD_PASSWORD",
        )

        manager.populate_credentials(config)

        mock_run.assert_not_called()
        assert config.tcp_endpoint is not None
        assert config.tcp_endpoint.password == "keyring-secret"

    @patch("sqlit.domains.connections.domain.password_command.run_password_command")
    def test_skips_command_when_password_already_set(self, mock_run: MagicMock) -> None:
        manager = _manager(db_password=None)
        config = ConnectionConfig(
            name="prod",
            db_type="mssql",
            server="example.database.windows.net",
            username="user",
            password="already-set",
            password_command="printenv TASKDB_PROD_PASSWORD",
        )

        manager.populate_credentials(config)

        mock_run.assert_not_called()
        assert config.tcp_endpoint is not None
        assert config.tcp_endpoint.password == "already-set"

    @patch(
        "sqlit.domains.connections.domain.password_command.run_password_command",
        side_effect=PasswordCommandError("exit 1: not set"),
    )
    def test_command_failure_leaves_password_unset(self, mock_run: MagicMock) -> None:
        manager = _manager(db_password=None)
        config = ConnectionConfig(
            name="prod",
            db_type="mssql",
            server="example.database.windows.net",
            username="user",
            password=None,
            password_command="printenv MISSING_VAR",
        )

        manager.populate_credentials(config)

        mock_run.assert_called_once()
        assert config.tcp_endpoint is not None
        assert config.tcp_endpoint.password is None

    def test_real_printenv_reads_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """End-to-end: printenv works the way users configure password_command."""
        monkeypatch.setenv("TASKDB_PROD_PASSWORD", "real-secret-value")
        manager = _manager(db_password=None)
        config = ConnectionConfig(
            name="prod",
            db_type="mssql",
            server="example.database.windows.net",
            username="iris_c_admin",
            password=None,
            password_command="printenv TASKDB_PROD_PASSWORD",
        )

        manager.populate_credentials(config)

        assert config.tcp_endpoint is not None
        assert config.tcp_endpoint.password == "real-secret-value"


class TestPopulateCredentialsSshPasswordCommand:
    @patch(
        "sqlit.domains.connections.domain.password_command.run_password_command",
        return_value="ssh-from-cmd",
    )
    def test_runs_ssh_password_command_when_keyring_empty(self, mock_run: MagicMock) -> None:
        manager = _manager(db_password="db-pw", ssh_password=None)
        config = ConnectionConfig(
            name="remote",
            db_type="postgresql",
            server="db.internal",
            username="dbuser",
            password="db-pw",
            ssh_enabled=True,
            ssh_host="bastion",
            ssh_username="sshuser",
            ssh_auth_type="password",
            ssh_password=None,
            ssh_password_command="printenv SSH_BASTION_PASSWORD",
        )

        manager.populate_credentials(config)

        mock_run.assert_called_once_with("printenv SSH_BASTION_PASSWORD")
        assert config.tunnel is not None
        assert config.tunnel.password == "ssh-from-cmd"


class TestConnectionFlowUsesManagerPasswordCommand:
    """Regression: flow short-circuited to manager and never ran password_command."""

    @patch(
        "sqlit.domains.connections.domain.password_command.run_password_command",
        return_value="tui-secret",
    )
    def test_populate_via_flow_with_manager(self, mock_run: MagicMock) -> None:
        services = MagicMock()
        services.credentials_service.get_password.return_value = None
        services.credentials_service.get_ssh_password.return_value = None
        manager = ConnectionManager(services)
        flow = ConnectionFlow(services=services, connection_manager=manager)

        config = ConnectionConfig(
            name="prod",
            db_type="mssql",
            server="example.database.windows.net",
            username="iris_c_admin",
            password=None,
            password_command="printenv TASKDB_PROD_PASSWORD",
        )
        flow.populate_credentials_if_missing(config)

        mock_run.assert_called_once_with("printenv TASKDB_PROD_PASSWORD")
        assert config.tcp_endpoint is not None
        assert config.tcp_endpoint.password == "tui-secret"

    @patch(
        "sqlit.domains.connections.domain.password_command.run_password_command",
        return_value="tui-secret",
    )
    def test_start_delivers_password_to_on_ready(self, mock_run: MagicMock) -> None:
        services = MagicMock()
        services.credentials_service.get_password.return_value = None
        services.credentials_service.get_ssh_password.return_value = None
        manager = ConnectionManager(services)
        flow = ConnectionFlow(services=services, connection_manager=manager)

        config = ConnectionConfig(
            name="prod",
            db_type="mssql",
            server="example.database.windows.net",
            username="iris_c_admin",
            password=None,
            password_command="printenv TASKDB_PROD_PASSWORD",
            options={"auth_type": "sql"},
        )
        ready: list = []
        flow.start(config, ready.append)

        assert len(ready) == 1
        assert ready[0].tcp_endpoint is not None
        assert ready[0].tcp_endpoint.password == "tui-secret"
        mock_run.assert_called_once_with("printenv TASKDB_PROD_PASSWORD")
