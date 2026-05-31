from setuptools import setup, find_packages

setup(
    name="soar-lite",
    version="1.0.0",
    description="SOAR Lite - Security Orchestration, Automation and Response",
    author="SOAR Lite",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "requests>=2.31.0",
        "python-dotenv>=1.0.0",
        "colorama>=0.4.6",
        "tabulate>=0.9.0",
        "tqdm>=4.66.0",
    ],
    entry_points={
        "console_scripts": [
            "soar-lite=main:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Topic :: Security",
        "Operating System :: OS Independent",
    ],
)
