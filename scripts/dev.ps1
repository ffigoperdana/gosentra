docker compose -f "$PSScriptRoot\..\deploy\docker-compose.dev.yml" run --rm dev @args; exit $LASTEXITCODE
