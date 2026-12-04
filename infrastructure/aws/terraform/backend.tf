# The state bucket is bootstrapped separately (see README.md). Terraform cannot
# create the bucket that holds its own state.
terraform {
  backend "s3" {
    bucket       = "mitig8it-tfstate-219244752688"
    key          = "prod/terraform.tfstate"
    region       = "us-east-2"
    encrypt      = true
    use_lockfile = true
  }
}
