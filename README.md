# vog_offload

Remote execution for Vog development. A submitter sends a snapshot to a
worker, tracks the job across disconnects, and retrieves verified results.
Surplex is the working proof of concept. This repository starts with the
requirements learned from using it for builds, reviews and blind evals.

The project is in design. Rust is preferred for the first lifecycle smoke
to reuse the workspace's Cargo toolchain. Packaging and the configuration
format remain open. [Design and deployment acceptance](DESIGN.md)
describes the proposed boundary between the tool, the worker administrator
and the eval harness.
