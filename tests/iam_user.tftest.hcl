##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#

mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }

  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }

  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/rotation-test" }
  }
}

variables {
  org = {
    organization_name = "example"
    organization_unit = "platform"
    environment_type  = "staging"
    environment_name  = "test"
  }
}

run "iam_user_rotation_defaults" {
  command = plan

  variables {
    settings = {
      type            = "iam_user"
      allowed_secrets = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:/platform/test/staging/iam-user/*"]
      iam_user = {
        allowed_users = ["arn:aws:iam::111122223333:user/service/*"]
      }
    }
  }

  assert {
    condition     = local.source_root == "lambda_code/iam_user/single"
    error_message = "iam_user must package the bundled IAM access key Lambda."
  }
  assert {
    condition     = length(terraform_data.function_pip) == 0 && length(terraform_data.function_golang) == 0
    error_message = "iam_user uses only the standard library and boto3; no pip or Go build must run."
  }
  assert {
    condition     = local.variables.PREVIOUS_KEY_ACTION == "deactivate"
    error_message = "The superseded key must be deactivated by default."
  }
  assert {
    condition     = !contains(keys(local.variables), "PASSWORD_LENGTH") && !contains(keys(local.variables), "API_PROVIDER")
    error_message = "iam_user must not receive password or API-key provider settings."
  }
  assert {
    condition     = aws_lambda_function.this.timeout == 120
    error_message = "iam_user needs the longer default timeout for key propagation."
  }
  assert {
    condition     = length(aws_iam_role_policy.iam_user_access_keys) == 1
    error_message = "iam_user must grant access key management on the allowed users."
  }
  assert {
    condition     = contains(data.aws_iam_policy_document.iam_user_access_keys[0].statement[0].resources, "arn:aws:iam::111122223333:user/service/*")
    error_message = "IAM key permissions must be scoped to settings.iam_user.allowed_users."
  }
  assert {
    condition     = length(data.aws_iam_policy_document.allowed_secrets[0].statement) == 2 && data.aws_iam_policy_document.allowed_secrets[0].statement[1].effect == "Deny"
    error_message = "iam_user must deny console-password secrets and must not get GetRandomPassword."
  }
  assert {
    condition     = !contains(data.aws_iam_policy_document.iam_user_access_keys[0].statement[0].actions, "iam:GetAccessKeyLastUsed")
    error_message = "The user comes from the secret name; GetAccessKeyLastUsed is not needed."
  }
}

run "iam_user_previous_key_action_keep" {
  command = plan

  variables {
    settings = {
      type            = "iam_user"
      timeout         = 90
      allowed_secrets = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:/platform/test/staging/iam-user/*"]
      iam_user = {
        allowed_users       = ["arn:aws:iam::111122223333:user/service/*"]
        previous_key_action = "keep"
      }
    }
  }

  assert {
    condition     = local.variables.PREVIOUS_KEY_ACTION == "keep"
    error_message = "previous_key_action must reach the Lambda."
  }
  assert {
    condition     = aws_lambda_function.this.timeout == 90
    error_message = "An explicit timeout must override the iam_user default."
  }
}

run "reject_iam_user_without_allowed_users" {
  command = plan

  variables {
    settings = {
      type            = "iam_user"
      allowed_secrets = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:/platform/test/staging/iam-user/*"]
    }
  }

  expect_failures = [aws_lambda_function.this]
}

run "reject_iam_user_without_allowed_secrets" {
  command = plan

  variables {
    settings = {
      type     = "iam_user"
      iam_user = { allowed_users = ["arn:aws:iam::111122223333:user/service/*"] }
    }
  }

  expect_failures = [aws_lambda_function.this]
}

run "reject_iam_user_multi_user" {
  command = plan

  variables {
    settings = {
      type            = "iam_user"
      multi_user      = true
      allowed_secrets = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:/platform/test/staging/iam-user/*"]
      iam_user        = { allowed_users = ["arn:aws:iam::111122223333:user/service/*"] }
    }
  }

  expect_failures = [aws_lambda_function.this]
}

run "reject_unknown_previous_key_action" {
  command = plan

  variables {
    settings = {
      type            = "iam_user"
      allowed_secrets = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:/platform/test/staging/iam-user/*"]
      iam_user = {
        allowed_users       = ["arn:aws:iam::111122223333:user/service/*"]
        previous_key_action = "purge"
      }
    }
  }

  expect_failures = [var.settings]
}

run "reject_timeout_below_test_budget" {
  command = plan

  variables {
    settings = {
      type            = "iam_user"
      timeout         = 60
      allowed_secrets = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:/platform/test/staging/iam-user/*"]
      iam_user        = { allowed_users = ["arn:aws:iam::111122223333:user/service/*"] }
    }
  }

  expect_failures = [aws_lambda_function.this]
}
